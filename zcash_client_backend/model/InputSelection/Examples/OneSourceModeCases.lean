import InputSelection.OneSourceComplete
import InputSelection.Examples.Fixtures
import InputSelection.Examples.OneSourceFixtures

/-!
# Examples for the hypotheses of the completeness of the search with one source value pool

The examples use the fixed context `oneSearch` of the module `OneSourceFixtures`:

* lower-bound modes for an attempt;
* a size estimate that falls when a spend is added, under which the sequence ends before a
  sufficient candidate within the limits;
* an empty selection that is sufficient and within the limits, while the search has no result.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OneSourceModeCases

open InputSelection
open InputSelection.SearchContext (lowerBoundModeFor_of_mem_of_single)
open InputSelection.Examples.Fixtures
  (saplingOne ironwoodOne orchardOne note ironwoodAttempt nu8Layout partialEstimate
    partialContext_validEstimate stylesFromNU6_3 ironwoodPayment rejectSettings ironwoodCounts)
open InputSelection.Examples.OneSourceFixtures
  (oneSearch oneSearch_guarantees paymentIronwood ironwoodLists globalTwo)

/-! ## Lower-bound modes for an attempt -/

/-- Under the closure states from NU6.3, Orchard is in the first stage of closure. For the attempt
with the only source value pool Ironwood, the change in Ironwood and the change in Sapling are
lower-bound modes, and the change in Orchard is not. For an attempt with the source value pools
Orchard and Ironwood, the change in Orchard is not a lower-bound mode either. -/
example :
    oneSearch.LowerBoundModeFor ironwoodAttempt ironwoodOne ∧
      oneSearch.LowerBoundModeFor ironwoodAttempt saplingOne ∧
      ¬ oneSearch.LowerBoundModeFor ironwoodAttempt orchardOne ∧
      ¬ oneSearch.LowerBoundModeFor
        { ironwoodAttempt with sources := PoolSet.ofBools false true true } orchardOne ∧
      oneSearch.LowerBoundModeFor
        { ironwoodAttempt with sources := PoolSet.ofBools false true true } ironwoodOne := by
  decide

/-- Under the guarantees, every change mode with a change output that the change strategy lists for
an attempt with one source value pool is a lower-bound mode for it. -/
example : oneSearch.LowerBoundModeFor ironwoodAttempt saplingOne :=
  lowerBoundModeFor_of_mem_of_single oneSearch_guarantees rfl (by decide) trivial

/-! ## A size estimate that falls when a spend is added -/

/-- A size estimate that falls when a spend is added. The argument `L` is the layout. The result is
`partialEstimate L`, plus 1,000,000 bytes when the Ironwood bundle has exactly 2 spends. -/
def bumpyEstimate (L : TransactionLayout) : Nat :=
  partialEstimate L + (if (L.shielded .ironwood).spends = 2 then 1_000_000 else 0)

/-- The layout context `nu8Layout` with the size estimate `bumpyEstimate`. -/
def bumpyLayout : LayoutContext := { nu8Layout with sizeEstimate := bumpyEstimate }

/-- The estimate `bumpyEstimate` has at least the bytes of each spend of `partialEstimate`, so it
satisfies `LayoutContext.EstimateCoversSpends`. -/
theorem bumpyLayout_coversSpends : bumpyLayout.EstimateCoversSpends :=
  fun closures spends outputs transparent x =>
    Nat.le_trans
      ((partialContext_validEstimate stylesFromNU6_3).coversSpends closures spends outputs
        transparent x)
      (Nat.le_add_right _ _)

/-- Three Ironwood notes of 20,000, at the positions 0 to 2. -/
def threeNotes : List Note := [note 20_000 0, note 20_000 1, note 20_000 2]

/-- The note lists of `threeNotes`, in the same order in both lists. -/
def threeSmall : SearchLists := ironwoodLists threeNotes threeNotes

/-- The stop at the bound needs a size estimate that does not fall as the numbers of a layout grow.
Under `bumpyLayout`, the estimate with 3 Ironwood spends is less than with 2, so the estimate does
not satisfy `LayoutContext.EstimateMonotone`. Two spends break the size bound, so both bounds are 2.
The search has no result. The candidate of the three notes is sufficient and within the limits with
the change in Ironwood: 60,000 pays the payment, the fee 15,000 and the change 5,000. -/
example :
    { oneSearch with layout := bumpyLayout }.valueBound threeSmall paymentIronwood .ironwood = 2 ∧
      ({ oneSearch with layout := bumpyLayout }.oneSourceSearch threeSmall paymentIronwood .ironwood
        .empty).outcome = .noResult ∧
      Sufficient ({ oneSearch with layout := bumpyLayout }.attemptContext paymentIronwood)
        (Candidate.ofNotes (Note.prefixIn threeNotes .ironwood 3)) ironwoodOne ∧
      { oneSearch with layout := bumpyLayout }.PassesLimitTest paymentIronwood
        (Candidate.ofNotes (Note.prefixIn threeNotes .ironwood 3)) ironwoodOne ∧
      bumpyLayout.sizeEstimate (bumpyLayout.layout (oneSearch.attemptContext paymentIronwood)
          ironwoodOne (ironwoodCounts 3)) <
        bumpyLayout.sizeEstimate (bumpyLayout.layout (oneSearch.attemptContext paymentIronwood)
          ironwoodOne (ironwoodCounts 2)) := by
  decide

/-! ## An empty selection -/

/-- The fixed context `oneSearch` with a change memo, no payout, the dust action `allowDustChange`,
the fixed fee 0, the limits `globalTwo`, and a change strategy that lists one change output in
Sapling for every attempt. -/
def emptyMemoSearch : SearchContext :=
  { oneSearch with
    payouts := { ironwoodPayment with payments := fun _ => [] }
    settings :=
      { rejectSettings with
        dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 }
        hasMemo := true }
    feeRule := .fixed 0
    limits := globalTwo
    listedModes := fun _ _ => [saplingOne] }

/-- Completeness needs a note in the source value pool. Under `emptyMemoSearch`, the candidate
without a note is sufficient and within the limits with the change in Sapling: its surplus is 0, the
change threshold with a change memo. One Ironwood spend with the change in Sapling breaks the limit
2 on the sum of the ZIP 218 numbers, and the search within the attempt in Ironwood has no result. -/
example :
    (emptyMemoSearch.oneSourceSearch (ironwoodLists [note 10_000 0] [note 10_000 0])
      ironwoodAttempt .ironwood .empty).outcome = .noResult ∧
      Sufficient (emptyMemoSearch.attemptContext ironwoodAttempt) (Candidate.ofNotes fun _ => [])
        saplingOne ∧
      emptyMemoSearch.PassesLimitTest ironwoodAttempt (Candidate.ofNotes fun _ => [])
        saplingOne := by
  decide

end InputSelection.Examples.OneSourceModeCases
