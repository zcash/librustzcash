import InputSelection.MostValuable
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for selections of an attempt with transparent outputs

An attempt with the only source value pool Ironwood, two eligible notes, and two P2PKH outputs that
every candidate of the attempt spends (`notesAndOutputs`): the candidate of a selection and of the
same notes without the outputs, the comparison of its spend counts with those of another selection,
the sum of its input totals, the input totals of two selections in the transparent input classes,
and the candidate of the most valuable notes. The two notes with one output worth `MAX_MONEY`, in
place of the two outputs, are worth more than `MAX_MONEY` in all, and the two notes alone are not.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SelectionCases

open InputSelection
open InputSelection.Examples.Fixtures (note noteCountsOf)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle output)

/-- Eligible notes over the floor 5,000 of an attempt with the only source value pool Ironwood: the
notes 60,000 at the position 0 and 80,000 at the position 1. Every candidate of the attempt spends
two P2PKH outputs worth 20,000 and 4,000. The second output is worth less than the floor. -/
def notesAndOutputs : EligibleNotes 5_000 :=
  { attemptSources := PoolSet.single .ironwood
    notes := fun
      | .ironwood => [note 60_000 0, note 80_000 1]
      | _ => []
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide
    outputs := [output p2pkh 20_000 0, output p2pkh 4_000 1] }

/-- The selection of the Ironwood note 60,000. -/
def firstNote : Selection notesAndOutputs :=
  { notes := fun
      | .ironwood => [note 60_000 0]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The candidate of the selection has one spend in the notes of Ironwood and two in the class of
P2PKH outputs, worth 60,000 and 24,000, and no spend in the class of post-quantum outputs. Its only
source value pool is Ironwood. The eligible notes and the outputs are worth 164,000 in all. -/
example :
    firstNote.candidate.counts (.notes .ironwood) = 1 ∧
      firstNote.candidate.counts (.transparent p2pkh) = 2 ∧
      firstNote.candidate.totals (.notes .ironwood) = 60_000 ∧
      firstNote.candidate.totals (.transparent p2pkh) = 24_000 ∧
      firstNote.candidate.counts (.transparent pqSingle) = 0 ∧
      firstNote.candidate.sources = PoolSet.single .ironwood ∧
      notesAndOutputs.totalValue = 164_000 := by
  decide

/-- The candidate of the selection is not a candidate of notes. The candidate of its notes without a
transparent output is one, by `Candidate.notesOnly_ofNotes`. -/
example :
    ¬ firstNote.candidate.NotesOnly ∧ (Candidate.ofNotes firstNote.notes).NotesOnly :=
  ⟨by decide, Candidate.notesOnly_ofNotes _⟩

/-- Without a transparent output, a candidate of a list of notes for each value pool has the spend
count 0 and the input total 0 in every transparent input class, and the eligible notes of an attempt
have the total value of the notes alone. -/
example (notes : Pool → List Note) (floor : Nat) (e : EligibleNotes floor) :
    Candidate.ofNotes notes =
        { counts := InputClass.ofPools (NoteCounts.ofNotes notes) 0
          totals := InputClass.ofPools (fun x => Note.valueSum (notes x)) 0 } ∧
      { e with outputs := [] }.totalValue = sumPools fun x => Note.valueSum (e.notes x) :=
  ⟨rfl, rfl⟩

/-- The spend counts and the input totals of the candidate of the selection agree, by
`Selection.countsAgree_candidate`, and its input totals sum to at most 164,000, by
`Selection.sumClasses_totals_le`. -/
example :
    firstNote.candidate.CountsAgree ∧ sumClasses firstNote.candidate.totals ≤ 164_000 :=
  ⟨firstNote.countsAgree_candidate, firstNote.sumClasses_totals_le⟩

/-- The selection of the note 60,000 and the selection of all eligible notes have the same input
total in the class of P2PKH outputs, by `Selection.totals_eq_of_pool?_eq_none`. -/
example :
    notesAndOutputs.allNotes.candidate.totals (.transparent p2pkh) =
      firstNote.candidate.totals (.transparent p2pkh) :=
  firstNote.totals_eq_of_pool?_eq_none notesAndOutputs.allNotes rfl

/-- The same fact for every list of notes, by `InputClass.ofParts_eq_of_pool?_eq_none`: the input
total in the class of P2PKH outputs depends on the outputs alone. -/
example (notes notes' : Pool → List Note) (outputs : List SpendableOutput) :
    (Candidate.ofNotes notes outputs).totals (.transparent p2pkh) =
      (Candidate.ofNotes notes' outputs).totals (.transparent p2pkh) :=
  InputClass.ofParts_eq_of_pool?_eq_none (fun x => Note.valueSum (notes x))
    (fun x => Note.valueSum (notes' x)) (SpendableOutput.valueIn outputs) (k := .transparent p2pkh)
    rfl

/-- One more Ironwood note adds one spend in the notes of Ironwood and changes no transparent input
class, by `Candidate.addsNote_ofNotes_update_append`. -/
example (l : List Note) :
    (Candidate.ofNotes (Fun.update firstNote.notes .ironwood l) notesAndOutputs.outputs).AddsInput
      (Candidate.ofNotes (Fun.update firstNote.notes .ironwood (l ++ [note 80_000 1]))
        notesAndOutputs.outputs) (.notes .ironwood) 80_000 :=
  Candidate.addsNote_ofNotes_update_append _ _ .ironwood l (note 80_000 1)

/-- The two eligible notes, the note 80,000 first. -/
def byValue : MostValuableArrangement notesAndOutputs :=
  { notes := fun
      | .ironwood => [note 80_000 1, note 60_000 0]
      | _ => []
    perm := by decide
    mostValuableFirst := by decide }

/-- The candidate of the most valuable note has the spend counts of the candidate of the selection
and input totals at least as great, by `MostValuableArrangement.totalsLe_mostValuable`. Its input
total is 80,000 in the notes of Ironwood and 24,000 in the class of P2PKH outputs. -/
example :
    firstNote.candidate.TotalsLe
        (byValue.mostValuable (NoteCounts.ofNotes firstNote.notes)).candidate ∧
      (byValue.mostValuable (noteCountsOf 0 0 1)).candidate.totals (.notes .ironwood) = 80_000 ∧
      (byValue.mostValuable (noteCountsOf 0 0 1)).candidate.totals (.transparent p2pkh) =
        24_000 :=
  ⟨byValue.totalsLe_mostValuable firstNote, by decide, by decide⟩

/-- The transparent outputs count in the bound `MAX_MONEY` on the total value: the two notes and an
output worth `MAX_MONEY` are worth more than `MAX_MONEY` in all, and the two notes alone are not. -/
example :
    ¬ { notesAndOutputs with outputs := [output p2pkh MAX_MONEY 0] }.totalValue ≤ MAX_MONEY ∧
      { notesAndOutputs with outputs := [] }.totalValue ≤ MAX_MONEY := by
  decide

end InputSelection.Examples.SelectionCases
