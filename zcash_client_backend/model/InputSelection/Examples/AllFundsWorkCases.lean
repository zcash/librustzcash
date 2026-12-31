import InputSelection.AllFundsWork
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the work limit of an all-funds request

A send-max of the outputs of two classes that do not all fit, with a work limit equal to its work,
with a smaller one, and with one below the number of its sets of sources (`fourOutputs`); requests
whose inputs all fit; a choice of Sapling notes that breaks a limit alone and not beside an Ironwood
note; a class with a useful length below the length of its list; a set with useful lengths of 0; a
request with the work limit in the place of its reason; requests with the work 0; a request with
lists out of range; and the theorems, instantiated. The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module. -/

namespace InputSelection.Examples.AllFundsWorkCases

open InputSelection
open InputSelection.Examples.Fixtures (zat note countsOf notesOf)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase otherLegacy otherCoinbase output)
open InputSelection.Examples.AllFundsFixtures

/-! ## A request whose inputs do not all fit -/

/-- The lists of the request `sendMaxOutputs 509` for the view `fourOutputsView`: two outputs of
5,000 of each of the two classes. -/
def fourOutputs : SearchLists := fourOutputsView.searchLists (sendMaxOutputs 509).params

/-- The work of a request. The byte budget is 509, and the inputs of the two classes have 151 and
179 bytes. The four outputs have 660 bytes and do not fit. Two outputs of one class with one of the
other fit, so both useful lengths are 2. There are 3 sets of sources, and the set of both classes
has the work 2. The work of the request is 5. -/
example :
    let q := sendMaxOutputs 509
    let useful := CountChoices.usefulLength q.withinLimits (q.lengths fourOutputs)
      (q.populated fourOutputs)
    q.withinLimits (legacyCounts 2 2) = false ∧
      useful (.transparent p2pkh) = 2 ∧ useful (.transparent otherLegacy) = 2 ∧
      (CountChoices.sourceSets (q.populated fourOutputs)).length = 3 ∧
      q.selectionWork fourOutputs = 5 := by
  decide

/-- The outcome with three work limits. With the limit 5, the work of the request, the wallet
returns the proposal that it returns without a limit. With the limit 4, the error has the work 5.
With the limit 2, the 3 sets of sources alone are too many, and the error has the number 3. -/
example :
    let q := sendMaxOutputs 509
    let outcome := q.maxSpendable fourOutputs
    outcome = .ok (.result (allFundsProposal (fun _ => []) [output p2pkh 5_000 0,
        output p2pkh 5_000 1, output otherLegacy 5_000 2] (.noChangeOutput none) [] (zat 1_000))) ∧
      q.withWorkLimit fourOutputs 5 outcome = outcome ∧
      q.withWorkLimit fourOutputs 4 outcome = .error (.selectionTooLarge 5 4) ∧
      q.withWorkLimit fourOutputs 2 outcome = .error (.selectionTooLarge 3 2) := by
  decide

/-- The limit for the whole request. The outcome of `AllFundsRequest.maxSpendableFinal` with the
limit is that of `AllFundsRequest.maxSpendable` with the limit, with the final proposal in the place
of the first one, by `AllFundsRequest.mapResultOk_withWorkLimit`. For the request with four outputs
and the limit 4, it is the same error. -/
example (q : AllFundsRequest) (lists : SearchLists) (limit : Nat)
    (modes? : Option (List ChangeMode)) :
    q.withWorkLimit lists limit (q.maxSpendableFinal lists modes?) =
        ProposalOutcome.mapResultOk (q.finalProposal lists modes?)
          (q.withWorkLimit lists limit (q.maxSpendable lists)) ∧
      (sendMaxOutputs 509).withWorkLimit fourOutputs 4
          ((sendMaxOutputs 509).maxSpendableFinal fourOutputs none) =
        .error (.selectionTooLarge 5 4) :=
  ⟨(q.mapResultOk_withWorkLimit lists limit _ _).symm, by decide⟩

/-! ## Inputs that all fit -/

/-- Five Ironwood notes that fit one transaction. There is 1 set of sources, and the work is 1. -/
example :
    (sendMaxNotes.populated fiveNotes).length = 1 ∧ sendMaxNotes.selectionWork fiveNotes = 1 := by
  decide

/-- The work of a request for which the inputs of each set of sources all fit is the number of its
sets of sources, by `AllFundsRequest.selectionWork_eq_length_of_withinLimits`. It does not depend on
the lengths of the lists while the same classes have a non-empty list. A list that becomes empty
changes the number of the sets. For notes of all three value pools, the work is at most 7, for lists
of any length. -/
example (lists : SearchLists)
    (h : ∀ S ∈ CountChoices.sourceSets (sendMaxNotes.populated lists), sendMaxNotes.withinLimits
      (CountChoices.fullChoice (sendMaxNotes.lengths lists) S) = true) :
    sendMaxNotes.selectionWork lists ≤ 7 := by
  rw [AllFundsRequest.selectionWork_eq_length_of_withinLimits h]
  have hsets := CountChoices.length_sourceSets (sendMaxNotes.populated lists)
  have hlength : (sendMaxNotes.populated lists).length ≤ sendMaxNotes.classes.length :=
    List.length_filter_le _ _
  have hclasses : sendMaxNotes.classes.length = 3 := by decide
  have hpow := Nat.pow_le_pow_right (n := 2) (by decide) (hclasses ▸ hlength)
  omega

/-- A choice with fewer inputs and greater numbers. The request is `sendMaxNotes` with the limit 5
on the sum of the ZIP 218 numbers, for three Sapling notes and one Ironwood note of 9,000 each.
Sapling is in the first stage of closure. All four notes have the sum 5: with the Ironwood note, a
builder adds no dummy output to the Sapling bundle. The three Sapling notes alone have the sum 7,
and two of them have the sum 6, so neither choice is within the limits. The wallet keeps the choice
of all four notes, with the mode fee 5,000. There are 3 sets of sources, and the work is 4, because
the inputs of the set of Sapling alone do not fit. So the hypothesis of
`AllFundsRequest.selectionWork_eq_length_of_withinLimits` is for each set, and not for the set of
all classes alone. -/
example :
    let q : AllFundsRequest := { sendMaxNotes with context := { sendMaxNotes.context with
      limits := { sendMaxNotes.context.limits with globalLimit := 5 } } }
    let lists := notesByValue
      (notesOf [note 9_000 0, note 9_000 1, note 9_000 2] [] [note 9_000 0])
    let sc := q.contextWith 0
    let sumOf := fun counts =>
      (sc.layout.layout (sc.ruleContext .general) q.mode counts).zip218Total
    sumOf (countsOf 3 0 1) = 5 ∧ sumOf (countsOf 3 0 0) = 7 ∧ sumOf (countsOf 2 0 0) = 6 ∧
      q.withinLimits (countsOf 3 0 1) = true ∧ q.withinLimits (countsOf 3 0 0) = false ∧
      q.withinLimits (countsOf 2 0 0) = false ∧
      q.select lists = .ok (some { counts := countsOf 3 0 1, residual := 31_000 }) ∧
      (CountChoices.sourceSets (q.populated lists)).length = 3 ∧ q.selectionWork lists = 4 := by
  decide

/-! ## Useful lengths -/

/-- A useful length below the length of a list. A coinbase shielding with the count 3 of the caller
has four P2PKH coinbase outputs, and one coinbase output of another class. Beside one output of the
other class, the bound leaves room for two of the P2PKH class. The set of both classes has the work
2. The set of the P2PKH class has the work 1, because its four outputs exceed the bound. With the 3
sets, the work is 6. -/
example :
    let q := shieldCoinbase 3
    let lists := (viewOf [output p2pkhCoinbase 50_000 0, output p2pkhCoinbase 50_000 1,
      output p2pkhCoinbase 50_000 2, output p2pkhCoinbase 50_000 3,
      output otherCoinbase 50_000 4]).searchLists q.params
    q.lengths lists (.transparent p2pkhCoinbase) = 4 ∧
      CountChoices.usefulLength q.withinLimits (q.lengths lists) (q.populated lists)
        (.transparent p2pkhCoinbase) = 2 ∧
      (CountChoices.sourceSets (q.populated lists)).map
        (CountChoices.setWork q.withinLimits (q.lengths lists)) = [2, 1, 0] ∧
      q.selectionWork lists = 6 := by
  decide

/-- Useful lengths of 0. The byte budget 180 has room for one input of either class, and not for one
of each. The set of both classes has the useful lengths 0 and 0 and the work 0, although its inputs
do not fit. The sets of one class pass with every input. The work is 3, the number of the sets. -/
example :
    let q := sendMaxOutputs 180
    let lists := (viewOf [output p2pkh 5_000 0, output otherLegacy 3_000 1]).searchLists q.params
    let useful := CountChoices.usefulLength q.withinLimits (q.lengths lists) (q.populated lists)
    q.withinLimits (legacyCounts 1 1) = false ∧
      useful (.transparent p2pkh) = 0 ∧ useful (.transparent otherLegacy) = 0 ∧
      q.selectionWork lists = 3 := by
  decide

/-- A set of one class with the useful length 0 has the work 1. The caller of a coinbase shielding
gives the count 0, and no choice is within the limits. Each of the two sets of one class has the
work 1, the set of both classes has the work 0, and the work of the request is 5. Without a limit,
the reason is the bound of the request. With the limit 4, the wallet returns the error of the limit,
and not that reason. -/
example :
    let q := shieldCoinbase 0
    let lists := (viewOf [output p2pkhCoinbase 50_000 0,
      output otherCoinbase 50_000 1]).searchLists q.params
    (CountChoices.sourceSets (q.populated lists)).map
        (CountChoices.setWork q.withinLimits (q.lengths lists)) = [0, 1, 1] ∧
      q.selectionWork lists = 5 ∧
      q.withWorkLimit lists 5 (q.maxSpendable lists) =
        .ok (.failure (some .outsidePathBound)) ∧
      q.withWorkLimit lists 4 (q.maxSpendable lists) = .error (.selectionTooLarge 5 4) := by
  decide

/-! ## The work 0, and lists out of range -/

/-- Requests without a set of sources. A view without an output has no eligible input. With the byte
budget 150, the cap of the P2PKH class is 0, and its list is empty beside an eligible output. The
work is 0 in both cases, and the outcome with the limit 0 is that without a limit. -/
example :
    let q := sendMaxOutputs 150
    let noOutput := (viewOf []).searchLists q.params
    let capZero := (viewOf [output p2pkh 5_000 0]).searchLists q.params
    q.selectionWork noOutput = 0 ∧ q.selectionWork capZero = 0 ∧
      q.withWorkLimit noOutput 0 (q.maxSpendable noOutput) =
        .ok (.failure (some .noEligibleInput)) ∧
      q.withWorkLimit capZero 0 (q.maxSpendable capZero) =
        .ok (.failure (some (.limitExceeded .transparentInputBytes))) := by
  decide

/-- When no named class has a non-empty list, the limit has no effect, by
`AllFundsRequest.selectionWork_eq_zero_iff` and `AllFundsRequest.withWorkLimit_of_le`. -/
example (q : AllFundsRequest) (lists : SearchLists) (hrange : q.passesRange lists = true)
    (h : q.populated lists = []) (limit : Nat) :
    q.withWorkLimit lists limit (q.maxSpendable lists) = q.maxSpendable lists :=
  AllFundsRequest.withWorkLimit_of_le hrange
    (AllFundsRequest.selectionWork_eq_zero_iff.mpr h ▸ Nat.zero_le limit) _

/-- The test of the range comes first. Two outputs of `MAX_MONEY` fail it, and the wallet returns
the error of the range, also with the limit 0. -/
example :
    let q := sendMaxOutputs 509
    let lists := (viewOf [output p2pkh MAX_MONEY 0,
      output otherLegacy MAX_MONEY 1]).searchLists q.params
    0 < q.selectionWork lists ∧
      q.withWorkLimit lists 0 (q.maxSpendable lists) = .error .inputsOutOfRange := by
  decide

/-! ## The theorems -/

/-- The error of a request with more work than the limit, by `AllFundsRequest.withWorkLimit_of_lt`
and `AllFundsRequest.withWorkLimit_of_lt_length`: for every outcome without the limit. -/
example (outcome : Except RequestError (ProposalOutcome AllFundsReason)) :
    (sendMaxOutputs 509).withWorkLimit fourOutputs 4 outcome = .error (.selectionTooLarge 5 4) ∧
      (sendMaxOutputs 509).withWorkLimit fourOutputs 2 outcome =
        .error (.selectionTooLarge 3 2) :=
  ⟨AllFundsRequest.withWorkLimit_of_lt (by decide) (by decide) (by decide) outcome,
    AllFundsRequest.withWorkLimit_of_lt_length (by decide) (by decide) outcome⟩

/-- The first proposal with the limit has the greatest residual, by
`AllFundsRequest.withWorkLimit_eq_ok_iff` and the theorem on the proposal without the limit. No
hypothesis is about the work. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (limit : Nat) (P : Proposal)
    (ha : q.Assumptions lists v)
    (h : q.withWorkLimit lists limit (q.maxSpendable lists) = .ok (.result P)) :
    ∃ r, q.IsGreatest lists v P r :=
  AllFundsRequest.greatestProposal_isGreatest ha ((AllFundsRequest.maxSpendable_eq_result_iff P).mp
    (AllFundsRequest.withWorkLimit_eq_ok_iff.mp h).2.2).2

/-- With a limit of at least the work, no outcome is the error of the limit, by
`AllFundsRequest.withWorkLimit_maxSpendable_cases`: the wallet returns a proposal, a failure with
one reason, or the error of the fee rule. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (limit : Nat)
    (ha : q.Assumptions lists v) (hle : q.selectionWork lists ≤ limit) :
    (∃ P, q.withWorkLimit lists limit (q.maxSpendable lists) = .ok (.result P)) ∨
      (∃ reason, q.withWorkLimit lists limit (q.maxSpendable lists) =
        .ok (.failure (some reason))) ∨
      q.withWorkLimit lists limit (q.maxSpendable lists) = .ok (.error .feeUnavailable) := by
  rcases AllFundsRequest.withWorkLimit_maxSpendable_cases ha limit with
    ⟨P, _, h, _⟩ | h | ⟨h, _⟩ | ⟨work, _, hlt, hwork⟩
  · exact Or.inl ⟨P, h⟩
  · exact Or.inr (Or.inl h)
  · exact Or.inr (Or.inr h)
  · omega

/-- A choice within the limits of the request with four outputs has at most two outputs of the P2PKH
class beside an output of the other class, by `AllFundsRequest.ChoiceWithinLimits.le_usefulLength`:
the useful length of the P2PKH class in the set of both classes is 2. -/
example (counts : SpendCounts) (h : (sendMaxOutputs 509).ChoiceWithinLimits fourOutputs counts)
    (hfirst : 0 < counts (.transparent p2pkh)) (hother : 0 < counts (.transparent otherLegacy)) :
    counts (.transparent p2pkh) ≤ 2 := by
  have hclasses : (sendMaxOutputs 509).classes =
      [.transparent p2pkh, .transparent otherLegacy] := by decide
  have hsources : CountChoices.sources (sendMaxOutputs 509).classes counts =
      [.transparent p2pkh, .transparent otherLegacy] := by
    rw [hclasses]
    refine List.filter_eq_self.mpr fun k hk => decide_eq_true ?_
    rcases List.mem_cons.mp hk with rfl | hk
    · exact hfirst
    · exact List.mem_singleton.mp hk ▸ hother
  have hle := h.le_usefulLength outputBytesLayout_validEstimate.monotone hfirst
  have hlength : CountChoices.usefulLength (sendMaxOutputs 509).withinLimits
      ((sendMaxOutputs 509).lengths fourOutputs) [.transparent p2pkh, .transparent otherLegacy]
      (.transparent p2pkh) = 2 := by decide
  rwa [hsources, hlength] at hle

/-- The number of the taken choices of the request with four outputs is at most its work 5, by
`AllFundsRequest.length_takenChoices_le_selectionWork`. The wallet takes 4 choices. -/
example :
    let q := sendMaxOutputs 509
    (q.takenChoices fourOutputs).length ≤ q.selectionWork fourOutputs ∧
      (q.takenChoices fourOutputs).length = 4 :=
  ⟨AllFundsRequest.length_takenChoices_le_selectionWork outputBytesLayout_validEstimate.monotone _,
    by decide⟩

end InputSelection.Examples.AllFundsWorkCases
