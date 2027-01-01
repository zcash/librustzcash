import InputSelection.AllFundsMaxSpendable
import InputSelection.Examples.AllFundsFailureFixtures

/-!
# Examples for an all-funds request without a proposal

The function for an all-funds request that asks for the inputs that one transaction can spend: a
proposal; each reason for which there is none, among them a missing value with a ZIP 233 amount; a
failed test of the range; and an error of the fee rule after a choice with a fee. The theorems on
the reasons follow, instantiated. The root module `InputSelection` and the model modules import no
example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.AllFundsFailureCases

open InputSelection
open InputSelection.Examples.Fixtures (countsOf notesOf note zat)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.AllFundsFailureFixtures

/-! ## A proposal, or a missing value -/

/-- A shielding of one output of 2,500 with the fixed fee 2,000. The residual is 500. The least
residual is 100 under `allowDustChange`, and the change is worth 500. It is 1,000 under the other
two dust actions, and 500 are missing. -/
example :
    let outcome := fun action => (shieldP2pkh action).maxSpendable
      ((viewOf [output p2pkh 2_500 0]).searchLists (shieldP2pkh action).params)
    outcome .allowDustChange = .ok (.result (allFundsProposal (fun _ => []) [output p2pkh 2_500 0]
        (.shielded .ironwood .one) [zat 500] (zat 2_000))) ∧
      outcome .reject = .ok (.failure (some (.valueMissing 500))) ∧
      outcome .addDustToFee = .ok (.failure (some (.valueMissing 500))) := by
  decide

/-- The missing value has the ZIP 233 amount. One output of 1,100 would have to cover the ZIP 233
amount 500 and the fixed fee 1,000, and the residual is -400. The least residual is 1, and 401 are
missing. -/
example :
    sendMaxZip233.maxSpendable ((viewOf [output p2pkh 1_100 0]).searchLists sendMaxZip233.params) =
      .ok (.failure (some (.valueMissing 401))) := by
  decide

/-- The missing value is that of one selection within the limits. Of two outputs of 600, one fits
the byte budget. With the fixed fee 1,000 its residual is -400, the least residual is 100, and 500
are missing. The two outputs together are worth 1,200, and would have the residual 200. -/
example :
    let q := shieldRoomForOne
    let lists := (viewOf [output p2pkh 600 0, output p2pkh 600 1]).searchLists q.params
    q.maxSpendable lists = .ok (.failure (some (.valueMissing 500))) ∧
      q.eligibleCounts lists (.transparent p2pkh) = 2 ∧
      q.lengths lists (.transparent p2pkh) = 1 := by
  decide

/-- The missing value is a natural number, and can exceed `MAX_MONEY`. A shielding with the
threshold 100 has one output of 1 and the fixed fee `MAX_MONEY`. The residual is `1 - MAX_MONEY`,
and `MAX_MONEY + 99` are missing. No wallet has such a fee. -/
example :
    let q := AllFundsRequest.shielding (allFunds (fun _ => false) [p2pkh] (.fixed MAX_MONEY))
      .ironwood 100
    q.maxSpendable ((viewOf [output p2pkh 1 0]).searchLists q.params) =
      .ok (.failure (some (.valueMissing (MAX_MONEY + 99)))) := by
  decide

/-! ## The reasons without a choice -/

/-- No eligible input. The view is empty, or its only output is worth 1,000, the floor of its class,
and not more. -/
example :
    let q := { sendMaxOutputs 310 with
      context := { (sendMaxOutputs 310).context with feeRule := fromNU8Rule } }
    q.maxSpendable ((viewOf []).searchLists q.params) = .ok (.failure (some .noEligibleInput)) ∧
      q.maxSpendable ((viewOf [output p2pkh 1_000 0]).searchLists q.params) =
        .ok (.failure (some .noEligibleInput)) := by
  decide

/-- Outside the bound of the request: a coinbase shielding with the count 0 of the caller. The
request with the byte budget 150 breaks that limit too, and the reason is the bound. With the count
1, the reason is the byte budget. -/
example :
    let outcome := fun limit budget => (shieldCoinbaseWithin limit budget).maxSpendable
      ((viewOf [output p2pkhCoinbase 50_000 0]).searchLists
        (shieldCoinbaseWithin limit budget).params)
    outcome 0 200_000 = .ok (.failure (some .outsidePathBound)) ∧
      outcome 0 150 = .ok (.failure (some .outsidePathBound)) ∧
      outcome 1 150 = .ok (.failure (some (.limitExceeded .transparentInputBytes))) := by
  decide

/-- One output with an input of 151 bytes and the byte budget 150. The cap of the class is 0, and
the list is empty. The number of eligible outputs is 1, so the reason is the byte budget, and not
that there is no eligible input. -/
example :
    let q := sendMaxOutputs 150
    let lists := (viewOf [output p2pkh 5_000 0]).searchLists q.params
    q.maxSpendable lists = .ok (.failure (some (.limitExceeded .transparentInputBytes))) ∧
      q.lengths lists (.transparent p2pkh) = 0 ∧
      q.eligibleCounts lists (.transparent p2pkh) = 1 := by
  decide

/-- A value pool with the cap 0 and an eligible note. The lists of Sapling are empty, and the wallet
has the number 1 of eligible notes. The reason is the limit of the Sapling bundle, and not that
there is no eligible input. -/
example :
    saplingCapZero.params.cap .sapling = 0 ∧
      saplingCapZero.eligibleCounts oneSaplingNoteLists (.notes .sapling) = 1 ∧
      saplingCapZero.lengths oneSaplingNoteLists (.notes .sapling) = 0 ∧
      saplingCapZero.maxSpendable oneSaplingNoteLists =
        .ok (.failure (some (.limitExceeded (.bundle .sapling)))) := by
  decide

/-- The written-out lists of the Sapling note are the lists of the view, for each value pool.
`decide` does not reduce the function that sorts the notes of a view, and the kernel evaluates it
for these lists of at most one note. -/
example :
    let lists := oneSaplingNote.searchLists saplingCapZero.params
    let L := saplingCapZero.locks
    ∀ x ∈ Pool.all, lists.mostValuable x L = oneSaplingNoteLists.mostValuable x L ∧
      lists.oldestFirst x L = oneSaplingNoteLists.oldestFirst x L := by
  decide +kernel

/-- The class of the reason is the first class of which one input satisfies the bound. An input of
the first class has 151 bytes and is within the byte budget 200, and the bound excludes it. An input
of the second class has 250 bytes. The reason is the byte budget, for the second class. -/
example :
    let q := secondClassOnly
    let lists := (viewOf [output p2pkh 5_000 0, output otherLegacy 5_000 1]).searchLists q.params
    q.maxSpendable lists = .ok (.failure (some (.limitExceeded .transparentInputBytes))) ∧
      q.firstOneInputClass? lists = some (.transparent otherLegacy) ∧
      q.context.limits.firstBreak? q.context.layout (q.layoutOf (countsAt p2pkh 1)) = none := by
  decide

/-! ## The errors -/

/-- The test of the range comes first, and is over all eligible inputs. The outputs of
`MAX_MONEY - 1`, `MAX_MONEY - 2` and 1 fail it. The total value of the class is absent, because it
exceeds `MAX_MONEY`. The byte budget 150 has room for no input, and the error is still that of the
range. No wallet has such outputs. -/
example :
    let q := sendMaxOutputs 150
    let lists := (viewOf [output p2pkh (MAX_MONEY - 1) 0, output p2pkh (MAX_MONEY - 2) 1,
      output p2pkh 1 2]).searchLists q.params
    q.eligibleTotal? lists (.transparent p2pkh) = none ∧
      q.maxSpendable lists = .error .inputsOutOfRange := by
  decide

/-- An error of the fee rule after a choice with a fee. The two inputs together have 351 bytes, and
the byte budget is 300, so the wallet takes two choices with one input each. The first has five
logical actions, with the fee 2,000,000,000,000,000. The second has six, and its fee exceeds
`MAX_MONEY`. The error ends the request. -/
example :
    fourPayments.takenChoices feeErrorLists = [countsAt p2pkh 1, countsAt otherLegacy 1] ∧
      fourPayments.modeFee (countsAt p2pkh 1) = 2_000_000_000_000_000 ∧
      fourPayments.price feeErrorLists (countsAt otherLegacy 1) = .error .feeUnavailable ∧
      fourPayments.maxSpendable feeErrorLists = .ok (.error .feeUnavailable) := by
  decide

/-! ## The theorems on the outcomes -/

/-- The assumptions of the theorems hold for the shielding with room for one output and the view of
two outputs of 600. -/
theorem shieldRoomForOne_assumptions :
    shieldRoomForOne.Assumptions
      ((viewOf [output p2pkh 600 0, output p2pkh 600 1]).searchLists shieldRoomForOne.params)
      (viewOf [output p2pkh 600 0, output p2pkh 600 1]) where
  preconditions := by decide
  agrees := WalletView.searchLists_agreesFor _ _ _
  passesRange := by decide
  validEstimate := outputBytesLayout_validEstimate
  coversTransparentInputs := outputBytesLayout_coversTransparentInputs
  classSize_pos := fun t _ => by
    show 0 < v7InputSize t.kind t.slot
    unfold v7InputSize
    split <;> split <;> decide

/-- Every eligible selection with at least one input within the limits misses at least 500, by
`AllFundsRequest.of_maxSpendable_eq_valueMissing`. -/
example (outputs : List SpendableOutput)
    (hs : shieldRoomForOne.EligibleSelection (viewOf [output p2pkh 600 0, output p2pkh 600 1])
      (fun _ => []) outputs)
    (hsome : ∃ k, 0 < (Candidate.ofNotes (fun _ => []) outputs).counts k)
    (hwithin : shieldRoomForOne.withinLimits (Candidate.ofNotes (fun _ => []) outputs).counts =
      true) :
    shieldRoomForOne.residualOf (Candidate.ofNotes (fun _ => []) outputs) ≤ -400 := by
  obtain ⟨_, _, _, _, hleast⟩ := AllFundsRequest.of_maxSpendable_eq_valueMissing
    (missing := 500) shieldRoomForOne_assumptions (by decide)
  have h := hleast _ _ hs hsome hwithin
  have hresidual : shieldRoomForOne.leastResidual = 100 := by decide
  omega

/-- When the mode fee of every taken choice is at most `MAX_MONEY`, the function returns a proposal
or one reason, and no error, by `AllFundsRequest.maxSpendable_cases`. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (h : ∀ counts ∈ q.takenChoices lists, q.modeFee counts ≤ MAX_MONEY) :
    (∃ P, q.maxSpendable lists = .ok (.result P)) ∨
      ∃ reason, q.maxSpendable lists = .ok (.failure (some reason)) := by
  rcases AllFundsRequest.maxSpendable_cases ha with ⟨P, _, hP, _⟩ | hfailure | ⟨_, counts, hc, hfee⟩
  · exact Or.inl ⟨P, hP⟩
  · exact Or.inr hfailure
  · exact absurd (h counts hc) (Nat.not_le_of_lt hfee)

/-- The function returns the proposal of `AllFundsRequest.greatestProposal`, by
`AllFundsRequest.maxSpendable_eq_result_iff`. -/
example (q : AllFundsRequest) (lists : SearchLists) (P : Proposal)
    (h : q.maxSpendable lists = .ok (.result P)) : q.greatestProposal lists = .ok (some P) :=
  ((AllFundsRequest.maxSpendable_eq_result_iff P).mp h).2

/-- What the reasons without a choice state, by
`AllFundsRequest.of_maxSpendable_eq_noEligibleInput`,
`AllFundsRequest.of_maxSpendable_eq_outsidePathBound` and
`AllFundsRequest.of_maxSpendable_eq_limitExceeded`. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (k : InputClass) (hk : 0 < q.eligibleCounts lists k) :
    q.maxSpendable lists ≠ .ok (.failure (some .noEligibleInput)) ∧
      (q.maxSpendable lists = .ok (.failure (some .outsidePathBound)) →
        q.pathBound.holds (SpendCounts.single k 1) = false) ∧
      ∀ limit, q.maxSpendable lists = .ok (.failure (some (.limitExceeded limit))) →
        ∃ j, ¬ q.context.limits.Respects q.context.layout (q.layoutOf (SpendCounts.single j 1))
          limit := by
  refine ⟨fun h => ?_, fun h => ?_, fun limit h => ?_⟩
  · exact Nat.lt_irrefl 0 (Nat.lt_of_lt_of_eq hk
      ((AllFundsRequest.of_maxSpendable_eq_noEligibleInput ha h).1 k))
  · exact (AllFundsRequest.of_maxSpendable_eq_outsidePathBound ha h).2.1 k hk
  · obtain ⟨⟨j, _, _, _, hbreak, _⟩, _⟩ := AllFundsRequest.of_maxSpendable_eq_limitExceeded ha h
    exact ⟨j, hbreak⟩

end InputSelection.Examples.AllFundsFailureCases
