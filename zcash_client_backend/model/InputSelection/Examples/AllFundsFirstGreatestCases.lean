import InputSelection.AllFundsFirstGreatest
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples of the first choice with the greatest residual

Two choices with the greatest residual, of which the wallet keeps the one whose sources come first;
two choices with different notes and the same residual; the theorems on the kept choice,
instantiated; and a selection that keeps no choice. The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module. -/

namespace InputSelection.Examples.AllFundsFirstGreatestCases

open InputSelection
open InputSelection.Examples.Fixtures (countsOf notesOf note)
open InputSelection.Examples.TransparentFixtures (p2pkh otherLegacy output)
open InputSelection.Examples.AllFundsFixtures

/-! ## Two choices of transparent outputs -/

/-- The lists of the request `sendMaxOutputs 330` for P2PKH outputs of 5,000 and 3,000, and an
output of 3,000 of the other class. -/
def threeOutputs : SearchLists :=
  (viewOf [output p2pkh 5_000 0, output p2pkh 3_000 1, output otherLegacy 3_000 2]).searchLists
    (sendMaxOutputs 330).params

/-- Two choices with the greatest residual, with the byte budget 330 and the fixed fee 1,000. The
inputs of the two classes have 151 and 179 bytes. All three outputs have 481 bytes and are not
within the limits. Two P2PKH outputs have 302 bytes, and one output of each class has 330 bytes.
Both choices have the residual 7,000. The sources of the choice with one output of each class come
first, and the wallet keeps that choice, although the other has the greater count of P2PKH outputs.
-/
example :
    let q := sendMaxOutputs 330
    let residual := fun counts => q.residualOf (q.candidateOf threeOutputs counts)
    q.withinLimits (legacyCounts 2 1) = false ∧
      residual (legacyCounts 2 0) = 7_000 ∧ residual (legacyCounts 1 1) = 7_000 ∧
      CountChoices.Precedes q.classes (legacyCounts 1 1) (legacyCounts 2 0) ∧
      q.select threeOutputs =
        .ok (some { counts := legacyCounts 1 1, residual := 7_000 }) := by
  decide

/-- The kept choice of the example before is the first one with the greatest residual of all choices
within the limits, by `AllFundsRequest.isFirstGreatest_of_select_eq_some`. -/
example : (sendMaxOutputs 330).IsFirstGreatest threeOutputs (legacyCounts 1 1) :=
  AllFundsRequest.isFirstGreatest_of_select_eq_some
    (c := { counts := legacyCounts 1 1, residual := 7_000 }) (by decide)

/-! ## Two choices with different notes -/

/-- Two choices with different notes and the same residual. Sapling has one note of 8,000, and
Orchard and Ironwood have one note of 9,000 each. The sum of the ZIP 218 numbers is at most 4. The
three notes together have the sum 5 and do not fit. The Sapling note with the Ironwood note has
three logical actions, because Sapling is in the first stage of closure, and the residual 14,000.
The Orchard note with the Ironwood note has four logical actions, and the same residual. The wallet
keeps the first choice, with the Sapling note. -/
example :
    let q : AllFundsRequest := { sendMaxNotes with context := { sendMaxNotes.context with
      limits := { sendMaxNotes.context.limits with globalLimit := 4 } } }
    let lists := notesByValue (notesOf [note 8_000 0] [note 9_000 0] [note 9_000 0])
    let residual := fun counts => q.residualOf (q.candidateOf lists counts)
    q.withinLimits (countsOf 1 1 1) = false ∧
      residual (countsOf 1 0 1) = 14_000 ∧ residual (countsOf 0 1 1) = 14_000 ∧
      CountChoices.Precedes q.classes (countsOf 1 0 1) (countsOf 0 1 1) ∧
      q.select lists = .ok (some { counts := countsOf 1 0 1, residual := 14_000 }) := by
  decide

/-! ## The theorems on the kept choice -/

/-- Every way to find the first choice with the greatest residual has the result of the selection,
by `AllFundsRequest.kept_eq_some_iff_isFirstGreatest`. The hypotheses are that the selection ends
without an error, and that `counts` is the first choice with the greatest residual. -/
example (q : AllFundsRequest) (lists : SearchLists) (kept : Option PricedChoice)
    (h : q.select lists = .ok kept) (counts : SpendCounts)
    (hfirst : q.IsFirstGreatest lists counts) :
    kept = some { counts := counts, residual := q.residualOf (q.candidateOf lists counts) } :=
  (AllFundsRequest.kept_eq_some_iff_isFirstGreatest h _).mpr ⟨hfirst, rfl⟩

/-- A selection ends without an error and keeps no choice exactly when no choice is within the
limits, by `AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`. With the byte budget
150, no P2PKH input fits, and the selection keeps no choice. So no choice of counts is within the
limits, and no choice is the first one with the greatest residual. -/
example :
    let q := sendMaxOutputs 150
    let lists := (viewOf [output p2pkh 5_000 0]).searchLists q.params
    (q.select lists = .ok none ↔ ∀ counts, ¬ q.ChoiceWithinLimits lists counts) ∧
      q.select lists = .ok none ∧ ∀ counts, ¬ q.IsFirstGreatest lists counts := by
  intro q lists
  have hiff := q.select_eq_none_iff_forall_not_choiceWithinLimits (lists := lists)
  have h : q.select lists = .ok none := by decide
  exact ⟨hiff, h, fun counts hfirst => hiff.mp h counts hfirst.toChoiceWithinLimits⟩

end InputSelection.Examples.AllFundsFirstGreatestCases
