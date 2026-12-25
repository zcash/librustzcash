import InputSelection.ClassSelectionFacts
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for the two selections of a request by class

An exact amount that the first notes by age are worth, and for which the wallet makes the second
selection; the same request with a further note that pays exactly for its own bundle; the excess of
two exact classes together; the causes for which the wallet refuses an excess; a class with
`everything` beside a class with `maxSpendable`; a class with `everything` without an eligible
input; an error of the fee rule in the first selection, and one in the second alone; and the
theorems on the two selections, instantiated. The root module `InputSelection` and the model modules
import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassSelectionCases

open InputSelection
open InputSelection.Examples.Fixtures
  (notesOf note noteCountsOf countsOf listWith)
open InputSelection.Examples.TransparentFixtures (p2pkh fromNU8Rule)
open InputSelection.Examples.OutputPaymentFixtures (viewWith)
open InputSelection.Examples.AllFundsFailureFixtures (noReports)
open InputSelection.Examples.ClassRequestFixtures

/-- The use of the excess 0 for a request that can have a change output in Ironwood. -/
def noExcess : ExcessUse :=
  { mode := .noChangeOutput (some (.shielded .ironwood)), changeValues := [], addedToFee := 0 }

/-! ## An exact amount -/

/-- Five old notes of 6,000 and a younger note of 30,000 for the exact amount 30,000. The first
selection has the five old notes. Its fee is 35,000, and the output would have the value -5,000. The
second selection has the one note of 30,000. Its fee is 20,000, and the output has the value
10,000. -/
example :
    let q := worked .nothing
    let lists := workedLists .nothing []
    let byAge := notesOf []
      [note 6_000 0, note 6_000 1, note 6_000 2, note 6_000 3, note 6_000 4] []
    let byValue := notesOf [] [note 30_000 5] []
    q.exactNotes? (lists.eligibleByAge q.locks) = some byAge ∧
      q.exactNotes? (lists.eligibleByValue q.params q.locks) = some byValue ∧
      q.exactUse? byAge = some noExcess ∧ q.exactUse? byValue = some noExcess ∧
      (q.firstSelection lists byAge noExcess.mode).price (countsOf 0 0 0) =
        .ok { counts := countsOf 0 0 0, residual := -5_000 } ∧
      (q.firstSelection lists byAge noExcess.mode).modeFee (countsOf 0 5 0) = 35_000 ∧
      (q.secondSelection lists byValue noExcess.mode).select =
        .ok (some { counts := countsOf 0 0 0, residual := 10_000 }) ∧
      (q.secondSelection lists byValue noExcess.mode).modeFee (countsOf 0 1 0) = 20_000 := by
  decide

/-- The stages of the same request. The first stage has no selected inputs, and the request goes on
to the second stage. -/
example :
    let q := worked .nothing
    let lists := workedLists .nothing []
    let s : SelectedInputs :=
      { exactNotes := notesOf [] [note 30_000 5] [], use := noExcess, counts := countsOf 0 0 0 }
    q.firstStage lists = .ok none ∧ q.secondStage lists = .selected s ∧
      q.step noReports lists = .selected s ∧ q.valueOf lists s = 10_000 := by
  decide

/- The written-out lists of the request are the lists of a view with the six Orchard notes, for each
value pool. `#guard` evaluates the test with compiled code: neither `decide` nor the kernel reduces
the function that sorts the notes of a view. -/
#guard
  let q := worked .nothing
  let v := viewWith .orchard [note 6_000 0, note 6_000 1, note 6_000 2, note 6_000 3, note 6_000 4,
    note 30_000 5] []
  let lists := v.searchLists q.params
  let written := workedLists .nothing []
  Pool.all.all fun x => decide (lists.mostValuable x q.locks = written.mostValuable x q.locks ∧
    lists.oldestFirst x q.locks = written.oldestFirst x q.locks)

/-- The same request, which also takes what one transaction can spend of Ironwood, with one Ironwood
note of 10,000. The note pays exactly for its own bundle: the fee is 30,000 with it, and 20,000
without it. Both choices of the second selection leave 10,000 to the output, and the wallet keeps
the choice with the note. The choice without a further input is the last one. -/
example :
    let t := ClassTake.all .maxSpendable
    let q := worked t
    let lists := workedLists t [note 10_000 0]
    let s := q.secondSelection lists (notesOf [] [note 30_000 5] []) noExcess.mode
    s.takenChoices = [countsOf 0 0 1, countsOf 0 0 0] ∧
      s.price (countsOf 0 0 0) = .ok { counts := countsOf 0 0 0, residual := 10_000 } ∧
      s.select = .ok (some { counts := countsOf 0 0 1, residual := 10_000 }) ∧
      s.modeFee (countsOf 0 1 1) = 30_000 ∧ s.modeFee (countsOf 0 1 0) = 20_000 := by
  decide

/-! ## The excess -/

/-- The excess is over all exact classes together. A Sapling note and an Orchard note of 13,000 are
worth 3,000 more than the exact amount 10,000 each. The threshold is 5,000. The excess 6,000 goes to
a change output, and the wallet refuses the excess 3,000 of one class alone. -/
example :
    let q := classRequest (.fixed 1_000) rejectFive (.exact 10_000) (.exact 10_000) .nothing
    let both := notesOf [note 13_000 0] [note 13_000 0] []
    let one := notesOf [note 13_000 0] [note 10_000 0] []
    q.excess both = 6_000 ∧
      q.exactUse? both =
        some { mode := .shielded .ironwood .one, changeValues := [6_000], addedToFee := 0 } ∧
      q.excess one = 3_000 ∧ q.exactUse? one = none ∧
      q.changeRefusal = .belowThreshold 5_000 := by
  decide

/-- The cause for which the wallet refuses an excess. The test of the closure comes first: the cause
is that the value pool of the change is closed, also when the account cannot receive change there.
For an open value pool, the cause is that the account cannot receive change. For a value pool that
is not active, the cause is the same. -/
example :
    let q := classRequest (.fixed 1_000) rejectFive .nothing (.exact 30_000) .nothing
    (withChangeClosure q .firstStage).changeRefusal = .changePoolClosed ∧
      (withChangeClosure (withoutChangeReceiver q) .secondStage).changeRefusal =
        .changePoolClosed ∧
      (withoutChangeReceiver q).changeRefusal = .cannotReceiveChange ∧
      (withChangeClosure (withoutChangeReceiver q) .notActive).changeRefusal =
        .cannotReceiveChange := by
  decide

/-! ## Classes with "all" -/

/-- Every Sapling note beside what one transaction can spend of Ironwood. The cap of Ironwood is 2,
and three Ironwood notes are eligible, so the first selection breaks a limit. The numbers of
eligible inputs are above the lengths of the lists. In the second selection the Sapling note is a
fixed input, and the wallet keeps the choice with two Ironwood notes. The selected inputs have the
Sapling note once. The fee is 6,000 and the output has the value 18,000. -/
example :
    let q := bothModes
    let lists := bothModesLists
    let use : ExcessUse := { mode := .noChangeOutput none, changeValues := [], addedToFee := 0 }
    let s : SelectedInputs :=
      { exactNotes := notesOf [] [] [], use := use, counts := countsOf 1 0 2 }
    q.allPart.eligibleCounts lists = countsOf 1 0 3 ∧
      (q.firstSelection lists (notesOf [] [] []) use.mode).choiceWithinLimits (countsOf 1 0 3) =
        false ∧
      (q.secondSelection lists (notesOf [] [] []) use.mode).fixed.counts = countsOf 1 0 0 ∧
      q.firstStage lists = .ok none ∧ q.secondStage lists = .selected s ∧
      (q.candidateOf lists s).counts = countsOf 1 0 2 ∧
      (q.residualContext s.exactNotes use.mode).modeFee (countsOf 1 0 2) = 6_000 ∧
      q.valueOf lists s = 18_000 := by
  decide

/-- A class with `everything` that has no eligible input gives no fixed input. The second selection
is that of the all-funds request over the classes with `maxSpendable`, as a selection of counts, by
`ClassRequest.secondSelection_eq_selection`. -/
example :
    let q := bothModes
    let notes := notesOf [] [] [note 8_000 0]
    let lists := classLists q notes notes
    let use : ExcessUse := { mode := .noChangeOutput none, changeValues := [], addedToFee := 0 }
    q.secondSelection lists (fun _ => []) use.mode = q.maxSpendablePart.selection lists := by
  intro q lists use
  exact ClassRequest.secondSelection_eq_selection (list := fun _ => []) (by decide) (by decide)
    (by decide)

/-! ## An error of the fee rule -/

/-- An error of the fee rule in the first stage ends the request. The marginal fee is
360,000,000,000,000. The mode fee of the exact Orchard note and the Sapling note together exceeds
`MAX_MONEY`. The mode fee of the Orchard note alone is 1,440,000,000,000,000, less than its value,
and the wallet does not go on to it. No standard rule has this marginal fee. -/
example :
    let q := classRequest (.zip317 360_000_000_000_000 2 .standardFromNU8) rejectFive
      (.all .maxSpendable) (.exact 1_450_000_000_000_000) .nothing
    let notes := notesOf [note 361_000_000_000_000 0] [note 1_450_000_000_000_000 0] []
    let lists := classLists q notes notes
    let s := q.firstSelection lists (notesOf [] [note 1_450_000_000_000_000 0] []) noExcess.mode
    q.firstStage lists = .error .feeUnavailable ∧
      q.step noReports lists = .error .feeUnavailable ∧
      MAX_MONEY < s.modeFee (countsOf 1 1 0) ∧
      s.modeFee (countsOf 0 1 0) = 1_440_000_000_000_000 := by
  decide

/-- The first stage of a request whose fee rule has no fee for one choice. The P2PKH input breaks
the byte budget, so the first stage computes no fee and has no selected inputs. -/
example :
    let q := highMarginalFee
    let lists := highMarginalFeeLists
    q.firstStage lists = .ok none ∧ q.reasonBeforeSelection? noReports lists = none ∧
      (q.firstSelection lists (notesOf [] [note 1_090_000_000_000_000 0] [])
        noExcess.mode).choiceWithinLimits (q.allPart.eligibleCounts lists) = false := by
  decide

/-- The second stage of the same request. The choice with the Sapling note and the Ironwood note is
within the limits, and its mode fee exceeds `MAX_MONEY`. The error ends the request. The mode fee of
the choice without a further input is at most `MAX_MONEY`. -/
example :
    let q := highMarginalFee
    let lists := highMarginalFeeLists
    let s := q.secondSelection lists (notesOf [] [note 1_090_000_000_000_000 0] []) noExcess.mode
    q.secondStage lists = .error .feeUnavailable ∧
      q.step noReports lists = .error .feeUnavailable ∧
      s.price (countsOf 1 0 1) = .error .feeUnavailable ∧
      s.modeFee (countsOf 1 1 1) = 2_160_000_000_000_000 ∧
      s.modeFee (countsOf 0 1 0) = 1_080_000_000_000_000 := by
  decide

/-! ## The theorems -/

/-- The notes of the exact classes: in each value pool they are the fewest first notes that are
worth the amount, they are worth at least the amount, and there are none without an amount. -/
example (q : ClassRequest) (list notes : Pool → List Note) (h : q.exactNotes? list = some notes)
    (x : Pool) :
    fewestNotesWorth? (q.exactAmount x) (list x) = some (notes x) ∧
      q.exactAmount x ≤ Note.valueSum (notes x) ∧ (q.exactAmount x = 0 → notes x = []) :=
  ⟨ClassRequest.exactNotes?_eq_some_iff.mp h x, ClassRequest.exactAmount_le_valueSum h x,
    ClassRequest.eq_nil_of_exactAmount_eq_zero h⟩

/-- An exact amount beyond the cap. The eligible notes of every exact class are worth its amount,
and some exact class gives no notes from its list by value. Then some value pool has a positive
exact amount, a list by value that gives no notes, and eligible notes that are worth the amount.
Every set of its eligible notes that is worth the amount has more notes than its cap. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (hamount : ∀ x, q.exactAmount x ≤ (lists.eligibleTotal? q.locks x).getD 0)
    (h : q.exactNotes? (lists.eligibleByValue q.params q.locks) = none) :
    ∃ x, 0 < q.exactAmount x ∧
      fewestNotesWorth? (q.exactAmount x) (lists.eligibleByValue q.params q.locks x) = none ∧
      q.exactAmount x ≤ (lists.eligibleTotal? q.locks x).getD 0 ∧
      ∀ s : List Note, Note.DistinctPositions s →
        (∀ n ∈ s, n ∈ (v x).eligibleFor q.locks q.params.floor) →
          q.exactAmount x ≤ Note.valueSum s → q.params.cap x < s.length := by
  obtain ⟨x, hx⟩ := ClassRequest.exactNotes?_eq_none_iff.mp h
  exact ⟨x, Nat.lt_of_le_of_lt (Nat.zero_le _) (fewestNotesWorth?_eq_none_iff.mp hx), hx,
    hamount x, fun _ hs hsub hworth => ClassRequest.cap_lt_length_of_worth ha hx hs hsub hworth⟩

/-- Of all selections of eligible inputs of the classes with `maxSpendable` within the limits, none
leaves the output with more value than the kept choice, for the same fixed inputs, by
`ClassRequest.secondSelection_greatest`. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (notes : Pool → List Note) (mode : ChangeMode) (c : PricedChoice)
    (h : (q.secondSelection lists notes mode).select = .ok (some c))
    (inputs : Pool → List Note) (outputs : List SpendableOutput)
    (hs : q.maxSpendablePart.EligibleSelection v inputs outputs) :
    let s := q.secondSelection lists notes mode
    let candidate := (Candidate.ofNotes inputs outputs).add s.fixed
    (∃ k, 0 < candidate.counts k) → s.withinLimits candidate.counts = true →
      s.residualOf candidate ≤ c.residual := by
  intro s candidate hsome hwithin
  obtain ⟨_, hc, hle⟩ := ClassRequest.secondSelection_greatest ha h hs hsome hwithin
  cases hc
  exact hle

/-- The candidate of a choice of the second selection is that of the selected inputs. The counts are
those of the choice with the full numbers of the classes with `everything`, and are at most the
lengths of the lists. -/
example (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note) (use : ExcessUse)
    (counts : SpendCounts) (hclasses : ∀ k, 0 < counts k → k ∈ q.maxSpendablePart.classes) :
    let s : SelectedInputs :=
      { exactNotes := notes
        use := use
        counts := fun k => counts k + q.everythingPart.eligibleCounts lists k }
    (∀ k, 0 < s.counts k → k ∈ q.allPart.classes) →
      (∀ k, s.counts k ≤ q.allPart.lengths lists k) →
        (q.secondSelection lists notes use.mode).candidateOf counts = q.candidateOf lists s := by
  intro s hall hlen
  rw [ClassRequest.candidateOf_eq_secondSelection hclasses,
    ClassRequest.candidateOf_eq_firstSelection hall hlen use.mode]

end InputSelection.Examples.ClassSelectionCases
