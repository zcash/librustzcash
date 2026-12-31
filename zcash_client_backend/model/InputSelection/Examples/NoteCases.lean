import InputSelection.MostValuable
import InputSelection.Examples.Fixtures

/-!
# Examples for notes, selections and the most valuable notes

Eligible notes in two value pools with notes of equal value (`twoPoolNotes`), and these notes in the
order in which storage lists the notes of one lock class, also as the result of
`EligibleNotes.byValue`; three selections with the same spend counts and their candidates; a
selection with the notes of another selection in another order, and its candidate; two arrangements
ordered most valuable first that differ in the order of notes of equal value, and the equal input
totals of their most valuable notes; a sufficient selection in `fee5000Context` and its most
valuable counterpart; the test of a search, and a spend count for which its converse direction fails
without the bound on the spend counts; a selection with no note in a source value pool of the
attempt; a spend count greater than the number of eligible notes, for which no selection exists; the
all-notes candidate; and three examples for which the dominance of the most valuable notes has no
conclusion: a change mode that is not a lower-bound mode, an admissible selection that is not
sufficient, and eligible notes worth more than `MAX_MONEY` in all. Beside the first of these, a
selection without a note in one source value pool of the attempt has a candidate for which the
change mode is a lower-bound mode. These two examples use the context `orchardSourceContext`, which
does not have the guarantees (`RuleContext.Guarantees`): it lists change in Orchard, in the first
stage of closure, also beside another source class. No change strategy of the model has such a list.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.NoteCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fee5000Context nu8Context nu8MemoContext orchardSourceContext ironwoodOne orchardOne nu8Layout
    countsOf noteCountsOf note)

/-! ## Eligible notes in two value pools -/

/-- Eligible notes over the floor 5,000 of an attempt with the source value pools Sapling
and Ironwood. Sapling has the notes 8,000 at the position 0, 25,000 at 1 and 25,000 at 2.
Ironwood has the notes 10,000 at the position 0, 30,000 at 1, 20,000 at 2 and 30,000 at 3.
Orchard has no eligible note. Each list is in the order of the positions. -/
def twoPoolNotes : EligibleNotes 5_000 :=
  { attemptSources := PoolSet.ofBools true false true
    notes := fun
      | .sapling => [note 8_000 0, note 25_000 1, note 25_000 2]
      | .orchard => []
      | .ironwood => [note 10_000 0, note 30_000 1, note 20_000 2, note 30_000 3]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The eligible notes `twoPoolNotes` in the order in which storage lists the notes of one lock
class most valuable first: by value from the most valuable, and notes of equal value by position. -/
def twoPoolByValue : MostValuableArrangement twoPoolNotes :=
  { notes := fun
      | .sapling => [note 25_000 1, note 25_000 2, note 8_000 0]
      | .orchard => []
      | .ironwood => [note 30_000 1, note 30_000 3, note 20_000 2, note 10_000 0]
    perm := by decide
    mostValuableFirst := by decide }

/- `EligibleNotes.byValue` sorts the lists with `List.mergeSort`, which `decide` cannot
reduce. `#guard` evaluates the function when the module is built, and the build fails when
the result differs from the lists of `twoPoolByValue`. -/
#guard Pool.all.all fun x => twoPoolNotes.byValue.notes x == twoPoolByValue.notes x

/-! ## Three selections with the same spend counts -/

/-- The note counts of the three selections: one note in Sapling and two in Ironwood. -/
def threeNoteCounts : NoteCounts := noteCountsOf 1 0 2

/-- The spend counts of the three selections: one spend in the notes of Sapling and two in the
notes of Ironwood. -/
def threeCounts : SpendCounts := InputClass.ofPools threeNoteCounts 0

/-- The oldest notes for `threeCounts`: the note 8,000 at the position 0 in Sapling, and the
notes 10,000 and 30,000 at the positions 0 and 1 in Ironwood. -/
def oldestSelection : Selection twoPoolNotes :=
  { notes := fun
      | .sapling => [note 8_000 0]
      | .orchard => []
      | .ironwood => [note 10_000 0, note 30_000 1]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- A selection between the oldest and the most valuable notes for `threeCounts`: the note
25,000 at the position 1 in Sapling, and the notes 30,000 and 20,000 at the positions 1 and
2 in Ironwood. -/
def betweenSelection : Selection twoPoolNotes :=
  { notes := fun
      | .sapling => [note 25_000 1]
      | .orchard => []
      | .ironwood => [note 30_000 1, note 20_000 2]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The candidates of the three selections have the spend counts `threeCounts`. The input
totals are 8,000 in Sapling and 40,000 in Ironwood for the oldest notes, 25,000 and 50,000
for the selection between, and 25,000 and 60,000 for the most valuable notes. The most
valuable notes in Sapling are the note at the position 1, and in Ironwood the notes at the
positions 1 and 3. -/
example :
    (∀ k, oldestSelection.candidate.counts k = threeCounts k) ∧
      (∀ k, betweenSelection.candidate.counts k = threeCounts k) ∧
      (∀ k, (twoPoolByValue.mostValuable threeNoteCounts).candidate.counts k = threeCounts k) ∧
      (∀ k, oldestSelection.candidate.totals k = countsOf 8_000 0 40_000 k) ∧
      (∀ k, betweenSelection.candidate.totals k = countsOf 25_000 0 50_000 k) ∧
      (∀ k, (twoPoolByValue.mostValuable threeNoteCounts).candidate.totals k =
        countsOf 25_000 0 60_000 k) ∧
      (twoPoolByValue.mostValuable threeNoteCounts).notes .sapling = [note 25_000 1] ∧
      (twoPoolByValue.mostValuable threeNoteCounts).notes .ironwood =
        [note 30_000 1, note 30_000 3] := by
  decide

/-- The candidate of each selection has spend counts and input totals that agree, and its
input totals sum to at most the total value 148,000 of the eligible notes. Orchard is not a
source value pool of the attempt and has the spend count 0. -/
example :
    twoPoolNotes.totalValue = 148_000 ∧
      oldestSelection.candidate.CountsAgree ∧ betweenSelection.candidate.CountsAgree ∧
      sumClasses oldestSelection.candidate.totals ≤ twoPoolNotes.totalValue ∧
      sumClasses betweenSelection.candidate.totals ≤ twoPoolNotes.totalValue ∧
      oldestSelection.candidate.counts (.notes .orchard) = 0 := by
  decide

/-- The selection `betweenSelection` with its Ironwood notes in the opposite order. -/
def betweenReversed : Selection twoPoolNotes :=
  { notes := fun
      | .sapling => [note 25_000 1]
      | .orchard => []
      | .ironwood => [note 20_000 2, note 30_000 1]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- Two selections with the same notes in each value pool have the same candidate, by
`Selection.candidate_eq_of_mem_iff`. The notes of each value pool of `betweenReversed` are
a permutation of those of `betweenSelection`. -/
example : betweenReversed.candidate = betweenSelection.candidate :=
  have hperm : ∀ x, (betweenReversed.notes x).Perm (betweenSelection.notes x) := by decide
  Selection.candidate_eq_of_mem_iff fun x _ => (hperm x).mem_iff

/-- The candidate of the most valuable notes has input totals at least those of the
candidate of each selection with the same spend counts, by
`MostValuableArrangement.totalsLe_mostValuable`. -/
example :
    betweenSelection.candidate.TotalsLe
      (twoPoolByValue.mostValuable (NoteCounts.ofNotes betweenSelection.notes)).candidate :=
  twoPoolByValue.totalsLe_mostValuable betweenSelection

/-! ## Notes of equal value -/

/-- The eligible notes `twoPoolNotes` ordered most valuable first, with the notes of equal
value in the order opposite to their positions. -/
def otherArrangement : MostValuableArrangement twoPoolNotes :=
  { notes := fun
      | .sapling => [note 25_000 2, note 25_000 1, note 8_000 0]
      | .orchard => []
      | .ironwood => [note 30_000 3, note 30_000 1, note 20_000 2, note 10_000 0]
    perm := by decide
    mostValuableFirst := by decide }

/-- The note counts with one note in Sapling and one in Ironwood. -/
def oneEach : NoteCounts := noteCountsOf 1 0 1

/-- For one spend in Sapling and one in Ironwood, the two arrangements have different most
valuable notes: the notes at the position 1 in both value pools for `twoPoolByValue`, and
the notes at the positions 2 and 3 for `otherArrangement`. The input totals are the same:
25,000 in Sapling and 30,000 in Ironwood. -/
example :
    (twoPoolByValue.mostValuable oneEach).notes .sapling ≠
        (otherArrangement.mostValuable oneEach).notes .sapling ∧
      (twoPoolByValue.mostValuable oneEach).notes .ironwood ≠
        (otherArrangement.mostValuable oneEach).notes .ironwood ∧
      (∀ k, (twoPoolByValue.mostValuable oneEach).candidate.totals k =
        (otherArrangement.mostValuable oneEach).candidate.totals k) := by
  decide

/-- The same two arrangements have the same candidate of the most valuable notes for all note
counts, by `MostValuableArrangement.candidate_mostValuable_eq`. -/
example (n : NoteCounts) :
    (twoPoolByValue.mostValuable n).candidate = (otherArrangement.mostValuable n).candidate :=
  twoPoolByValue.candidate_mostValuable_eq otherArrangement n

/-! ## The dominance of the most valuable notes -/

/-- In `fee5000Context`, the mode fee for `threeCounts` is 20,000. The candidate of the
oldest notes, worth 48,000, does not pay the payment of 40,000 and the mode fee, and is not
sufficient. The candidate of `betweenSelection`, worth 75,000, has the surplus 15,000 and is
sufficient in one change output in Ironwood. That change mode is a lower-bound mode for it,
because Ironwood is open. The candidate of the most valuable notes, worth 85,000, has the
surplus 25,000. -/
example :
    fee5000Context.modeFee ironwoodOne threeCounts = 20_000 ∧
      ¬ RuleV0 fee5000Context oldestSelection.candidate ironwoodOne ∧
      ¬ Sufficient fee5000Context oldestSelection.candidate ironwoodOne ∧
      fee5000Context.surplus betweenSelection.candidate ironwoodOne = 15_000 ∧
      LowerBoundMode fee5000Context betweenSelection.candidate ironwoodOne ∧
      Sufficient fee5000Context betweenSelection.candidate ironwoodOne ∧
      fee5000Context.surplus (twoPoolByValue.mostValuable threeNoteCounts).candidate ironwoodOne =
        25_000 := by
  decide

/-- The candidate of the most valuable notes with the spend counts of `betweenSelection` is
sufficient, and is within the limits exactly when the candidate of `betweenSelection` is, by
`MostValuableArrangement.dominance`, for every arrangement ordered most valuable first. -/
example (a : MostValuableArrangement twoPoolNotes) (limits : Limits) :
    Sufficient fee5000Context (a.mostValuable (NoteCounts.ofNotes betweenSelection.notes)).candidate
        ironwoodOne ∧
      (limits.WithinLimits nu8Layout (nu8Layout.layout fee5000Context ironwoodOne
          (a.mostValuable (NoteCounts.ofNotes betweenSelection.notes)).candidate.counts) ↔
        limits.WithinLimits nu8Layout
          (nu8Layout.layout fee5000Context ironwoodOne betweenSelection.candidate.counts)) :=
  MostValuableArrangement.dominance (by decide) (by decide) (by decide) a limits nu8Layout

/-! ## The test of a search -/

/-- The test of a search for `threeCounts`: some selection with these spend counts is
sufficient exactly when the candidate of the most valuable notes for them is, by
`MostValuableArrangement.exists_sufficient_iff`. The most valuable notes are sufficient, so
a sufficient selection with these spend counts exists. -/
example :
    ∃ s : Selection twoPoolNotes, NoteCounts.ofNotes s.notes = threeNoteCounts ∧
      Sufficient fee5000Context s.candidate ironwoodOne :=
  (MostValuableArrangement.exists_sufficient_iff (a := twoPoolByValue) (by decide) (by decide)
    (by decide)).mpr (by decide)

/-- The converse direction of the test holds only with the bound on the spend counts. For
four Sapling spends and two Ironwood spends, the most valuable notes hold the three Sapling
notes and the two Ironwood notes 30,000. The mode fee for them is 25,000, and their candidate is
sufficient. No selection has four Sapling notes, so no selection with these spend counts
is sufficient. -/
example :
    (twoPoolByValue.mostValuable (noteCountsOf 4 0 2)).candidate.counts (.notes .sapling) = 3 ∧
      fee5000Context.modeFee ironwoodOne
        (twoPoolByValue.mostValuable (noteCountsOf 4 0 2)).candidate.counts = 25_000 ∧
      Sufficient fee5000Context (twoPoolByValue.mostValuable (noteCountsOf 4 0 2)).candidate
        ironwoodOne ∧
      ¬ ∃ s : Selection twoPoolNotes, NoteCounts.ofNotes s.notes = noteCountsOf 4 0 2 ∧
        Sufficient fee5000Context s.candidate ironwoodOne := by
  refine ⟨by decide, by decide, by decide, ?_⟩
  intro ⟨s, hcounts, _⟩
  have h : NoteCounts.ofNotes s.notes .sapling ≤ _ := s.counts_le .sapling
  rw [hcounts] at h
  exact absurd h (by decide)

/-! ## A source value pool of the attempt without a spend -/

/-- A selection with no Sapling note: the notes 30,000 at the positions 1 and 3 in
Ironwood. -/
def ironwoodOnlySelection : Selection twoPoolNotes :=
  { notes := fun
      | .ironwood => [note 30_000 1, note 30_000 3]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- Sapling is a source value pool of the attempt, and the candidate of
`ironwoodOnlySelection` has the spend count 0 there. Its only source value pool is Ironwood.
The mode fee is 10,000, the surplus is 10,000, and the candidate is sufficient. The most
valuable notes with the same spend counts are the same two notes. -/
example :
    twoPoolNotes.attemptSources .sapling = true ∧
      ironwoodOnlySelection.candidate.counts (.notes .sapling) = 0 ∧
      ironwoodOnlySelection.candidate.sources .sapling = false ∧
      fee5000Context.surplus ironwoodOnlySelection.candidate ironwoodOne = 10_000 ∧
      Sufficient fee5000Context ironwoodOnlySelection.candidate ironwoodOne ∧
      (twoPoolByValue.mostValuable (NoteCounts.ofNotes
          ironwoodOnlySelection.notes)).notes .ironwood =
        [note 30_000 1, note 30_000 3] := by
  decide

/-! ## A spend count greater than the number of eligible notes -/

/-- Sapling has three eligible notes, so no selection has four Sapling notes. The most
valuable notes for four Sapling spends are the three Sapling notes, and their candidate has
the spend count 3 in Sapling. -/
example :
    (¬ ∃ s : Selection twoPoolNotes, NoteCounts.ofNotes s.notes = noteCountsOf 4 0 0) ∧
      (twoPoolByValue.mostValuable (noteCountsOf 4 0 0)).candidate.counts (.notes
          .sapling) = 3 := by
  rw [EligibleNotes.exists_selection_counts_iff]
  decide

/-! ## The all-notes candidate -/

/-- The all-notes candidate has the spend counts 3 in Sapling and 4 in Ironwood, and the
input totals 58,000 and 90,000. The candidate of the most valuable notes for those spend
counts has the same spend counts and input totals. -/
example :
    (∀ k, twoPoolNotes.allNotes.candidate.counts k = countsOf 3 0 4 k) ∧
      (∀ k, twoPoolNotes.allNotes.candidate.totals k = countsOf 58_000 0 90_000 k) ∧
      (∀ k, (twoPoolByValue.mostValuable (NoteCounts.ofNotes
          twoPoolNotes.allNotes.notes)).candidate.totals
        k = twoPoolNotes.allNotes.candidate.totals k) := by
  decide

/-- The same equality as candidates, for every arrangement ordered most valuable first, by
`MostValuableArrangement.candidate_mostValuable_allNotes`. -/
example (a : MostValuableArrangement twoPoolNotes) :
    (a.mostValuable (NoteCounts.ofNotes twoPoolNotes.allNotes.notes)).candidate =
      twoPoolNotes.allNotes.candidate :=
  a.candidate_mostValuable_allNotes

/-! ## A change mode that is not a lower-bound mode -/

/-- Eligible notes over the floor 1,000 of an attempt with the source value pools Orchard
and Ironwood: the note 50,000 at the position 0 in Orchard, and the notes 5,000 and 60,000
at the positions 0 and 1 in Ironwood. -/
def crossingNotes : EligibleNotes 1_000 :=
  { attemptSources := PoolSet.ofBools false true true
    notes := fun
      | .sapling => []
      | .orchard => [note 50_000 0]
      | .ironwood => [note 5_000 0, note 60_000 1]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection of the Orchard note and the Ironwood note 5,000. -/
def crossingSelection : Selection crossingNotes :=
  { notes := fun
      | .sapling => []
      | .orchard => [note 50_000 0]
      | .ironwood => [note 5_000 0]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The eligible notes `crossingNotes` ordered most valuable first. -/
def crossingByValue : MostValuableArrangement crossingNotes :=
  { notes := fun
      | .sapling => []
      | .orchard => [note 50_000 0]
      | .ironwood => [note 60_000 1, note 5_000 0]
    perm := by decide
    mostValuableFirst := by decide }

/-- In `orchardSourceContext`, the account can receive change only in Orchard, which is in the first
stage of closure, and the change strategy lists change there also beside another source class. One
change output in Orchard is not a lower-bound mode for the candidate of `crossingSelection`, because
Ironwood is another source value pool. That candidate is sufficient. The most valuable notes with
the same spend counts hold the Ironwood note 60,000. Its candidate is not sufficient: the input
total 60,000 of Ironwood is not less than 50,000, the value that leaves the transaction apart from
the payments in Orchard. -/
example :
    crossingNotes.totalValue ≤ MAX_MONEY ∧
      ¬ LowerBoundMode orchardSourceContext crossingSelection.candidate orchardOne ∧
      Sufficient orchardSourceContext crossingSelection.candidate orchardOne ∧
      ¬ Sufficient orchardSourceContext
        (crossingByValue.mostValuable (NoteCounts.ofNotes crossingSelection.notes)).candidate
        orchardOne := by
  decide

/-- The selection of the Orchard note alone. -/
def orchardOnlySelection : Selection crossingNotes :=
  { notes := fun
      | .orchard => [note 50_000 0]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The attempt has the source value pools Orchard and Ironwood. The candidate of
`orchardOnlySelection` has the spend count 0 in Ironwood, and its only source value pool is
Orchard. One change output in Orchard is a lower-bound mode for that candidate. -/
example :
    crossingNotes.attemptSources .ironwood = true ∧
      orchardOnlySelection.candidate.counts (.notes .ironwood) = 0 ∧
      LowerBoundMode orchardSourceContext orchardOnlySelection.candidate orchardOne := by
  decide

/-- The restriction to lower-bound modes is needed. Without the hypothesis that the change
mode is a lower-bound mode for the candidate of the selection, the sufficiency part of
`MostValuableArrangement.dominance` is false. -/
example :
    ¬ ∀ (floor : Nat) (e : EligibleNotes floor) (ctx : RuleContext) (m : ChangeMode)
      (s : Selection e) (a : MostValuableArrangement e),
      e.totalValue ≤ MAX_MONEY → Sufficient ctx s.candidate m →
        Sufficient ctx (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate m := by
  intro h
  have hsuff := h 1_000 crossingNotes orchardSourceContext orchardOne crossingSelection
    crossingByValue (by decide) (by decide)
  exact absurd hsuff (by decide)

/-! ## An admissible selection that is not sufficient -/

/-- Eligible notes over the floor 1,000 of an attempt with the source value pool Ironwood:
the notes 50,000 and 52,000 at the positions 0 and 1. -/
def dustNotes : EligibleNotes 1_000 :=
  { attemptSources := PoolSet.ofBools false false true
    notes := fun
      | .ironwood => [note 50_000 0, note 52_000 1]
      | _ => []
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection of the Ironwood note 50,000. -/
def dustSelection : Selection dustNotes :=
  { notes := fun
      | .ironwood => [note 50_000 0]
      | _ => []
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The eligible notes `dustNotes` ordered most valuable first. -/
def dustByValue : MostValuableArrangement dustNotes :=
  { notes := fun
      | .ironwood => [note 52_000 1, note 50_000 0]
      | _ => []
    perm := by decide
    mostValuableFirst := by decide }

/-- In `nu8MemoContext`, the request has a change memo, the dust action is `reject` and the policy
dust threshold is 5,000. The candidate of `dustSelection` has the surplus 0 and is admissible, but
not sufficient. The most valuable notes with the same spend counts are the note 52,000. Its
candidate has the surplus 2,000, which is positive and less than the policy dust threshold, and is
not admissible. -/
example :
    LowerBoundMode nu8MemoContext dustSelection.candidate ironwoodOne ∧
      nu8MemoContext.surplus dustSelection.candidate ironwoodOne = 0 ∧
      Admissible nu8MemoContext dustSelection.candidate ironwoodOne ∧
      ¬ Sufficient nu8MemoContext dustSelection.candidate ironwoodOne ∧
      nu8MemoContext.surplus (dustByValue.mostValuable (NoteCounts.ofNotes
          dustSelection.notes)).candidate
        ironwoodOne = 2_000 ∧
      ¬ Admissible nu8MemoContext (dustByValue.mostValuable (NoteCounts.ofNotes
          dustSelection.notes)).candidate
        ironwoodOne := by
  decide

/-- The sufficiency part of `MostValuableArrangement.dominance` with "admissible" in place
of "sufficient" is false. -/
example :
    ¬ ∀ (floor : Nat) (e : EligibleNotes floor) (ctx : RuleContext) (m : ChangeMode)
      (s : Selection e) (a : MostValuableArrangement e),
      e.totalValue ≤ MAX_MONEY → LowerBoundMode ctx s.candidate m →
        Admissible ctx s.candidate m →
        Admissible ctx (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate m := by
  intro h
  have hadm := h 1_000 dustNotes nu8MemoContext ironwoodOne dustSelection dustByValue (by decide)
    (by decide) (by decide)
  exact absurd hadm (by decide)

/-! ## Eligible notes worth more than `MAX_MONEY` in all -/

/-- Eligible notes over the floor 5 of an attempt with the source value pools Sapling and
Ironwood: the notes 10 and 20 at the positions 0 and 1 in Sapling, and the note
`MAX_MONEY - 10` at the position 0 in Ironwood. -/
def rangeNotes : EligibleNotes 5 :=
  { attemptSources := PoolSet.ofBools true false true
    notes := fun
      | .sapling => [note 10 0, note 20 1]
      | .orchard => []
      | .ironwood => [note (MAX_MONEY - 10) 0]
    distinctPositions := by decide
    floor_lt_value := by decide
    notes_of_not_source := by decide }

/-- The selection of the Sapling note 10 and the Ironwood note. -/
def rangeSelection : Selection rangeNotes :=
  { notes := fun
      | .sapling => [note 10 0]
      | .orchard => []
      | .ironwood => [note (MAX_MONEY - 10) 0]
    distinctPositions := by decide
    mem_eligible := by decide }

/-- The eligible notes `rangeNotes` ordered most valuable first. -/
def rangeByValue : MostValuableArrangement rangeNotes :=
  { notes := fun
      | .sapling => [note 20 1, note 10 0]
      | .orchard => []
      | .ironwood => [note (MAX_MONEY - 10) 0]
    perm := by decide
    mostValuableFirst := by decide }

/-- The eligible notes are worth `MAX_MONEY + 20` in all. In `nu8Context`, the candidate of
`rangeSelection` has the sum of input totals `MAX_MONEY` and is sufficient in one change
output in Ironwood, a lower-bound mode for it. The most valuable notes with the same spend
counts hold the Sapling note 20. Their input totals sum to `MAX_MONEY + 10`, and their
candidate is not sufficient. -/
example :
    rangeNotes.totalValue = MAX_MONEY + 20 ∧
      LowerBoundMode nu8Context rangeSelection.candidate ironwoodOne ∧
      Sufficient nu8Context rangeSelection.candidate ironwoodOne ∧
      sumClasses (rangeByValue.mostValuable (NoteCounts.ofNotes
          rangeSelection.notes)).candidate.totals =
        MAX_MONEY + 10 ∧
      ¬ Sufficient nu8Context (rangeByValue.mostValuable (NoteCounts.ofNotes
          rangeSelection.notes)).candidate
        ironwoodOne := by
  decide

/-- The hypothesis on the total value of the eligible notes is needed. Without it, the
sufficiency part of `MostValuableArrangement.dominance` is false. -/
example :
    ¬ ∀ (floor : Nat) (e : EligibleNotes floor) (ctx : RuleContext) (m : ChangeMode)
      (s : Selection e) (a : MostValuableArrangement e),
      LowerBoundMode ctx s.candidate m → Sufficient ctx s.candidate m →
        Sufficient ctx (a.mostValuable (NoteCounts.ofNotes s.notes)).candidate m := by
  intro h
  have hsuff := h 5 rangeNotes nu8Context ironwoodOne rangeSelection rangeByValue (by decide)
    (by decide)
  exact absurd hsuff.admissible.inRange (by decide)

end InputSelection.Examples.NoteCases
