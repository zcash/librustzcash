import InputSelection.ChoiceOrder
import InputSelection.Examples.TransparentFixtures

/-!
# Examples of the order of the choices of counts

The order of the choices of the notes of three value pools, on pairs of choices: with different
sources, with the same sources, and with a first source in the choice with the smaller counts, also
for notes and transparent inputs; the order of the taken choices; and the laws of the order,
instantiated. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module. -/

namespace InputSelection.Examples.ChoiceOrderCases

open InputSelection
open InputSelection.CountChoices
open InputSelection.Examples.Fixtures (countsOf)
open InputSelection.Examples.TransparentFixtures (p2pkh otherLegacy)

/-- The keys of the examples: the notes of Sapling, of Orchard and of Ironwood. -/
def keys : List InputClass := [.notes .sapling, .notes .orchard, .notes .ironwood]

/-- Choices with different sources. The choice with an input at the first key at which the sources
differ comes first, whatever the counts. One Sapling note comes before nine Orchard notes. One note
of Sapling and one of Ironwood come before nine Sapling notes. -/
example :
    Precedes keys (countsOf 1 0 0) (countsOf 0 9 0) ∧
      Precedes keys (countsOf 1 0 1) (countsOf 9 0 0) ∧
      ¬ Precedes keys (countsOf 9 0 0) (countsOf 1 0 1) ∧
      sources keys (countsOf 1 0 1) = [.notes .sapling, .notes .ironwood] := by
  decide

/-- Choices with the same sources. The choice with the greater count at the first key at which the
counts differ comes first. Two Sapling notes and one Ironwood note come before one Sapling note and
nine Ironwood notes. -/
example :
    Precedes keys (countsOf 2 0 1) (countsOf 1 0 9) ∧
      ¬ Precedes keys (countsOf 1 0 9) (countsOf 2 0 1) ∧
      Precedes keys (countsOf 1 0 9) (countsOf 1 0 8) := by
  decide

/-- Notes and transparent inputs. The keys are the notes of Ironwood and two transparent input
classes. The sources of all keys come before the counts of the notes: one note with an output of
each class comes before two notes with an output of the first class. -/
example :
    let keys : List InputClass := [.notes .ironwood, .transparent p2pkh, .transparent otherLegacy]
    let counts := fun a b c : Nat => fun k : InputClass =>
      if k = .notes .ironwood then a else if k = .transparent p2pkh then b
      else if k = .transparent otherLegacy then c else 0
    Precedes keys (counts 1 1 1) (counts 2 1 0) ∧
      ¬ Precedes keys (counts 2 1 0) (counts 1 1 1) := by
  decide

/-- The taken choices are in the order, by `CountChoices.pairwise_taken`. Each key has the greatest
count 2, and at most three notes pass the test. -/
example :
    let test := fun counts : SpendCounts => decide (sumClasses counts ≤ 3)
    let bounds := countsOf 2 2 2
    taken test bounds keys = [countsOf 1 1 1, countsOf 2 1 0, countsOf 1 2 0, countsOf 2 0 1,
        countsOf 1 0 2, countsOf 2 0 0, countsOf 0 2 1, countsOf 0 1 2, countsOf 0 2 0,
        countsOf 0 0 2] ∧
      (taken test bounds keys).Pairwise (Precedes keys) :=
  ⟨by decide, pairwise_taken _ (by decide) (by decide)⟩

/-- Of two different choices with inputs of the keys alone, exactly one comes before the other, by
`CountChoices.precedes_or_precedes_of_ne` and `CountChoices.Precedes.not_symm`. -/
example (n n' : SpendCounts) (hn : ∀ k, k ∉ keys → n k = 0) (hn' : ∀ k, k ∉ keys → n' k = 0)
    (hne : n ≠ n') :
    Precedes keys n n' ∧ ¬ Precedes keys n' n ∨ Precedes keys n' n ∧ ¬ Precedes keys n n' :=
  (precedes_or_precedes_of_ne hn hn' hne).imp (fun h => ⟨h, h.not_symm⟩) fun h => ⟨h, h.not_symm⟩

end InputSelection.Examples.ChoiceOrderCases
