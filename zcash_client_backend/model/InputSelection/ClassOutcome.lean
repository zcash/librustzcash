import InputSelection.ClassSelectionFacts

/-!
# The outcome of a request by class

This module defines the function for a request by class (`ClassRequest.outcome`). The wallet makes
the checks of the request first (`ClassRequest.checkError?`), then the test of the range over all
named classes, and then the stages (`ClassRequest.step`). For selected inputs that leave the output
of the request with at least its least value, the outcome is a proposal (`ClassRequest.proposal?`).
For a smaller value, the outcome is the failure with the missing value.

The transaction of selected inputs pays the mode fee and what the wallet adds to the fee
(`ClassRequest.paid`).

The module also defines the facts of selected inputs (`ClassRequest.IsSelection`), and holds these
theorems, under the assumptions of `ClassRequest.Assumptions`:

* the input totals of notes of the exact classes and of first inputs of the classes with "all" sum
  to at most `MAX_MONEY` (`ClassRequest.sumClasses_totals_le_maxMoney`). So the test of the range in
  a price never fails;
* inputs of either selection within the limits have the facts
  (`ClassRequest.isSelection_of_withinLimits`);
* the inputs are worth the value of the output, the excess and the mode fee
  (`ClassRequest.IsSelection.sumClasses_totals_eq`). So selected inputs with at least the least
  value have a proposal (`ClassRequest.IsSelection.exists_proposal?`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

/-! ## The function -/

/-- The amount in zatoshis that the transaction of selected inputs pays: the mode fee, and what the
wallet adds to the fee. The argument `q` is the request, `lists` is the lists, and `s` is the
selected inputs. It is a natural number, and can exceed `MAX_MONEY` when the output of the request
has less than its least value. -/
def paid (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Nat :=
  (q.residualContext s.exactNotes s.use.mode).modeFee (q.candidateOf lists s).counts +
    s.use.addedToFee

/-- The balance of the transaction of selected inputs. The argument `q` is the request, `lists` is
the lists, and `s` is the selected inputs. The change values are those of the use of the excess, and
the fee is `q.paid lists s`. The result is `none` when one of these amounts exceeds `MAX_MONEY`. The
value of the output has no part in the function. So a balance can exist for selected inputs that
leave the output with less than its least value, and for which there is no proposal. -/
def balance? (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) :
    Option TransactionBalance :=
  let result : RuleV1Result := { changeValues := s.use.changeValues, feePaid := q.paid lists s }
  if h : result.feePaid ≤ MAX_MONEY ∧ ∀ v ∈ result.changeValues, v ≤ MAX_MONEY then
    some (result.toBalance h.1 h.2)
  else none

/-- The proposal of selected inputs, or `none` without a balance (`ClassRequest.balance?`). The
argument `q` is the request, `lists` is the lists, and `s` is the selected inputs. The attempt of
the proposal holds the sources: a request by class makes no attempts. The proposal has no field for
the value of the output of the request. -/
def proposal? (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Option Proposal :=
  (q.balance? lists s).map fun b =>
    { attempt :=
        { sources := (q.candidateOf lists s).sources
          locks := q.locks
          kind := .general
          outputs := q.outputsOf lists s }
      notes := q.notesOf lists s
      changeMode := s.use.mode
      balance := b }

/-- The outcome for the value of the stages. The argument `q` is the request, `lists` is the lists,
and the last argument is the value. A failure and an error stay the same. Selected inputs have a
proposal when the output of the request has at least its least value, and otherwise the failure with
the value that is missing. A proposal of the function is the first proposal of the request, before
free inputs. -/
def stepOutcome (q : ClassRequest) (lists : SearchLists) :
    ClassStep → ProposalOutcome ClassReason
  | .failure reason => .failure reason
  | .error err => .error err
  | .selected s =>
    if (q.leastValue : Int) ≤ q.valueOf lists s then
      match q.proposal? lists s with
      | some P => .result P
      | none => .failure none
    else .failure (some (.allFunds (.valueMissing (q.leastValue - q.valueOf lists s).toNat)))

/-- When the outcome for the value of the stages is a proposal, the value is selected inputs with at
least the least value, and the proposal is theirs. -/
theorem stepOutcome_eq_result {q : ClassRequest} {lists : SearchLists} {t : ClassStep}
    {P : Proposal} (h : q.stepOutcome lists t = .result P) :
    ∃ s, t = .selected s ∧ (q.leastValue : Int) ≤ q.valueOf lists s ∧
      q.proposal? lists s = some P := by
  cases t with
  | failure _ => nomatch h
  | error _ => nomatch h
  | selected s =>
    rw [stepOutcome] at h
    split at h
    next hle =>
      split at h
      next _ hP =>
        cases h
        exact ⟨s, rfl, hle, hP⟩
      next => nomatch h
    next => nomatch h

/-- The outcome for the value of the stages is a failure with a reason in two cases. The value is
that failure; or the value is selected inputs that leave the output with less than its least value,
and the reason is the value that is missing. -/
theorem stepOutcome_eq_failure {q : ClassRequest} {lists : SearchLists} {t : ClassStep}
    {reason : ClassReason} (h : q.stepOutcome lists t = .failure (some reason)) :
    t = .failure (some reason) ∨ ∃ s, t = .selected s ∧
      q.valueOf lists s < q.leastValue ∧
      reason = .allFunds (.valueMissing (q.leastValue - q.valueOf lists s).toNat) := by
  cases t with
  | failure _ => exact Or.inl (congrArg ClassStep.failure (ProposalOutcome.failure.inj h))
  | error _ => nomatch h
  | selected s =>
    rw [stepOutcome] at h
    split at h
    next => split at h <;> nomatch h
    next hle =>
      exact Or.inr ⟨s, rfl, Int.not_le.mp hle,
        (Option.some.inj (ProposalOutcome.failure.inj h)).symm⟩

/-- The outcome for the value of the stages is an error only for that error. -/
theorem stepOutcome_eq_error {q : ClassRequest} {lists : SearchLists} {t : ClassStep}
    {err : SearchError} (h : q.stepOutcome lists t = .error err) : t = .error err := by
  cases t with
  | failure _ => nomatch h
  | error _ => exact congrArg ClassStep.error (ProposalOutcome.error.inj h)
  | selected s =>
    rw [stepOutcome] at h
    split at h
    next => split at h <;> nomatch h
    next => nomatch h

/-- The stages of a request after its checks. The argument `q` is the request, `reports` is the
reports of storage, and `lists` is the lists. The result is the error of the first check that fails,
and the error `inputsOutOfRange` when the named classes fail the test of the range. Otherwise it is
the value of the stages. -/
def checkedStep (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    Except ClassRequestError ClassStep :=
  match q.checkError? with
  | some err => .error err
  | none =>
    if q.namedPart.passesRange lists = true then .ok (q.step reports lists)
    else .error (.request .inputsOutOfRange)

/-- The function for a request by class. The argument `q` is the request, `reports` is the reports
of storage, and `lists` is the lists. The result is the error of a check or of the test of the range
(`ClassRequest.checkedStep`), and otherwise the outcome of the stages. A proposal is the first
proposal of the request. A wallet returns the value of `ClassRequest.outcomeFinal`, which has the
free inputs too. -/
def outcome (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    Except ClassRequestError (ProposalOutcome ClassReason) :=
  (q.checkedStep reports lists).map (q.stepOutcome lists)

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {notes : Pool → List Note}
  {use : ExcessUse} {reports : EverythingReports}

/-- Under the assumptions, the checks and the test of the range pass. -/
theorem checkedStep_eq (ha : q.Assumptions lists v) (reports : EverythingReports) :
    q.checkedStep reports lists = .ok (q.step reports lists) := by
  rw [checkedStep, ha.passesChecks]
  exact ite_eq_left ha.passesRange

/-- Under the assumptions, the outcome of the function is that of the stages. -/
theorem outcome_eq_stepOutcome (ha : q.Assumptions lists v) (reports : EverythingReports) :
    q.outcome reports lists = .ok (q.stepOutcome lists (q.step reports lists)) := by
  rw [outcome, checkedStep_eq ha]
  rfl

/-! ## The range -/

/-- The first notes of a list of each value pool are worth at most the eligible notes of the value
pool. The argument `q` is the request, `lists` is the lists, and `list` is the list of notes of each
value pool. The proposition holds for the lists by age and for the lists by value. -/
def WithinTotals (q : ClassRequest) (lists : SearchLists) (list : Pool → List Note) : Prop :=
  ∀ x, .notes x ∈ q.namedPart.classes → ∀ total, lists.eligibleTotal? q.locks x = some total →
    Note.valueSum (list x) ≤ total

/-- The lists by age are within the totals: the total of a value pool is that of its list by age and
the remainder. -/
theorem withinTotals_eligibleByAge (q : ClassRequest) (lists : SearchLists) :
    q.WithinTotals lists (lists.eligibleByAge q.locks) := fun x _ total h => by
  obtain ⟨z, _, hz⟩ := Option.map_eq_some_iff.mp h
  rw [← hz]
  exact Nat.le_add_right _ _

/-- The lists by value are within the totals, for lists that agree with the view. -/
theorem withinTotals_eligibleByValue (hagree : lists.AgreesFor v q.params [q.locks]) :
    q.WithinTotals lists (lists.eligibleByValue q.params q.locks) := fun x hx total h =>
  AllFundsRequest.sum_values_le (q := q.namedPart) hagree (.notes x) hx total h

/-- The input totals are in the range.

Hypotheses: the assumptions hold; `notes` is the notes of the exact classes from lists within the
totals; and `counts` has inputs of classes with "all" alone.

Conclusion: the input totals of the first inputs for `counts` and of `notes` together sum to at most
`MAX_MONEY`. -/
theorem sumClasses_totals_le_maxMoney (ha : q.Assumptions lists v) {list : Pool → List Note}
    (hlist : q.WithinTotals lists list) (hnotes : q.exactNotes? list = some notes)
    (mode : ChangeMode) {counts : SpendCounts}
    (hclasses : ∀ k, 0 < counts k → k ∈ q.allPart.classes) :
    sumClasses ((q.firstSelection lists notes mode).candidateOf counts).totals ≤ MAX_MONEY := by
  obtain ⟨hsome, hle⟩ := (AllFundsRequest.passesRange_eq_true_iff ..).mp ha.passesRange
  have hfirst : ∀ k, 0 < counts k → ((q.allPart.values lists k).take (counts k)).sum ≤
      (q.namedPart.eligibleTotal? lists k).getD 0 := fun k hk => by
    have hnamed := mem_namedPart_of_mem_allPart (hclasses k hk)
    obtain ⟨total, htotal⟩ := Option.isSome_iff_exists.mp (hsome k hnamed)
    rw [htotal]
    exact Nat.le_trans (ListNat.sum_le_sum_of_sublist (List.take_sublist _ _))
      (AllFundsRequest.sum_values_le (q := q.namedPart) ha.agrees k hnamed total htotal)
  have hexact : ∀ x, 0 < q.exactAmount x → .notes x ∈ q.namedPart.classes ∧
      Note.valueSum (notes x) ≤ (q.namedPart.eligibleTotal? lists (.notes x)).getD 0 :=
    fun x hx => by
      have hnamed := (AllFundsRequest.notes_mem_classes_iff _ x).mpr
        (namedPool_of_exactAmount_pos ha hx)
      obtain ⟨total, htotal⟩ := Option.isSome_iff_exists.mp (hsome _ hnamed)
      refine ⟨hnamed, ?_⟩
      rw [htotal]
      obtain ⟨_, htake⟩ := fewestNotesWorth?_eq_some_iff.mp (exactNotes?_eq_some_iff.mp hnotes x)
      rw [← htake]
      exact Nat.le_trans (ListNat.sum_le_sum_of_sublist ((List.take_sublist _ _).map Note.value))
        (hlist x hnamed total htotal)
  have hclass : ∀ k, 0 < ((q.firstSelection lists notes mode).candidateOf counts).totals k →
      k ∈ q.namedPart.classes ∧ ((q.firstSelection lists notes mode).candidateOf counts).totals k ≤
        (q.namedPart.eligibleTotal? lists k).getD 0 := by
    refine InputClass.of_notes_of_transparent (P := fun k =>
      0 < ((q.firstSelection lists notes mode).candidateOf counts).totals k →
        k ∈ q.namedPart.classes ∧
          ((q.firstSelection lists notes mode).candidateOf counts).totals k ≤
            (q.namedPart.eligibleTotal? lists k).getD 0) (fun x hpos => ?_) (fun t hpos => ?_)
    · change 0 < ((q.allPart.values lists (.notes x)).take (counts (.notes x))).sum +
        Note.valueSum (notes x) at hpos
      show _ ∧ ((q.allPart.values lists (.notes x)).take (counts (.notes x))).sum +
        Note.valueSum (notes x) ≤ _
      by_cases hk : 0 < counts (.notes x)
      · have hamount : q.exactAmount x = 0 := ClassTake.exactAmount_of_isAll
          ((notes_mem_over_iff x).mp (hclasses _ hk)).2
        rw [eq_nil_of_exactAmount_eq_zero hnotes hamount]
        exact ⟨mem_namedPart_of_mem_allPart (hclasses _ hk), hfirst _ hk⟩
      · rw [Nat.eq_zero_of_not_pos hk, List.take_zero, List.sum_nil, Nat.zero_add] at hpos ⊢
        refine hexact x (Nat.pos_of_ne_zero fun hamount => ?_)
        rw [eq_nil_of_exactAmount_eq_zero hnotes hamount] at hpos
        exact Nat.lt_irrefl 0 hpos
    · by_cases hk : 0 < counts (.transparent t)
      · exact ⟨mem_namedPart_of_mem_allPart (hclasses _ hk), hfirst _ hk⟩
      · change 0 < ((q.allPart.values lists (.transparent t)).take
          (counts (.transparent t))).sum + 0 at hpos
        rw [Nat.eq_zero_of_not_pos hk] at hpos
        exact absurd hpos (Nat.lt_irrefl 0)
  exact Nat.le_trans (ListSum.sum_map_le_of_nodup_of_pos InputClass.all_nodup
    (fun k _ hpos => (hclass k hpos).1) fun k _ => by
      cases Nat.eq_zero_or_pos (((q.firstSelection lists notes mode).candidateOf counts).totals
        k) with
      | inl hzero =>
        rw [hzero]
        exact Nat.zero_le _
      | inr hpos => exact (hclass k hpos).2) hle

/-! ## The facts of selected inputs -/

/-- The facts of selected inputs, of either stage. The argument `q` is the request, `lists` is the
lists, and `s` is the selected inputs. The structure does not say that the output of the request has
at least its least value. -/
structure IsSelection (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Prop where
  /-- The use is that of the excess of the notes of the exact classes. -/
  use_eq : q.exactUse? s.exactNotes = some s.use
  /-- The counts are of classes with "all" alone. -/
  mem_classes : ∀ k, 0 < s.counts k → k ∈ q.allPart.classes
  /-- The lists have as many inputs as the counts. -/
  le_lengths : ∀ k, s.counts k ≤ q.allPart.lengths lists k
  /-- The candidate is within the limits, in the change mode of the use. -/
  withinLimits : (q.residualContext s.exactNotes s.use.mode).withinLimits
    (q.candidateOf lists s).counts = true
  /-- The mode fee is at most `MAX_MONEY`. -/
  modeFee_le : (q.residualContext s.exactNotes s.use.mode).modeFee (q.candidateOf lists s).counts ≤
    MAX_MONEY
  /-- The input totals sum to at most `MAX_MONEY`. -/
  inRange : sumClasses (q.candidateOf lists s).totals ≤ MAX_MONEY

/-- The facts of inputs within the limits, for notes of the exact classes from lists within the
totals.

Hypotheses: the assumptions hold; `notes` is the notes of the exact classes from the lists `list`,
and `use` is the use of their excess; `counts` has inputs of classes with "all" alone, and at most
as many of each class as its list; the candidate of `counts` in the first selection for `notes` is
within the limits; and its mode fee is at most `MAX_MONEY`.

Conclusion: the selected inputs with `notes`, `use` and `counts` have the facts of
`ClassRequest.IsSelection`, and the value of the output is the residual of that candidate. -/
theorem isSelection_of_withinLimits (ha : q.Assumptions lists v) {list : Pool → List Note}
    (hlist : q.WithinTotals lists list) (hnotes : q.exactNotes? list = some notes)
    (huse : q.exactUse? notes = some use) {counts : SpendCounts}
    (hclasses : ∀ k, 0 < counts k → k ∈ q.allPart.classes)
    (hlen : ∀ k, counts k ≤ q.allPart.lengths lists k)
    (hwithin : (q.firstSelection lists notes use.mode).choiceWithinLimits counts = true)
    (hfee : (q.firstSelection lists notes use.mode).modeFee
      ((q.firstSelection lists notes use.mode).candidateOf counts).counts ≤ MAX_MONEY) :
    q.IsSelection lists { exactNotes := notes, use := use, counts := counts } ∧
      q.valueOf lists { exactNotes := notes, use := use, counts := counts } =
        (q.firstSelection lists notes use.mode).residualOf
          ((q.firstSelection lists notes use.mode).candidateOf counts) := by
  have hcandidate := candidateOf_eq_firstSelection
    (s := { exactNotes := notes, use := use, counts := counts }) hclasses hlen use.mode
  refine ⟨⟨huse, hclasses, hlen, ?_, ?_, ?_⟩, ?_⟩
  · rw [hcandidate]
    exact hwithin
  · rw [hcandidate]
    exact hfee
  · rw [hcandidate]
    exact sumClasses_totals_le_maxMoney ha hlist hnotes use.mode hclasses
  · unfold valueOf
    rw [hcandidate]
    rfl

namespace IsSelection

variable {s : SelectedInputs}

/-- The value of the inputs. The input totals sum to the value of the output of the request, the
change values, and what the transaction pays (`ClassRequest.paid`). The equation is one of integers:
the value of the output can be less than 0. -/
theorem sumClasses_totals_eq (h : q.IsSelection lists s) :
    (sumClasses (q.candidateOf lists s).totals : Int) =
      q.valueOf lists s + s.use.changeValues.sum + q.paid lists s := by
  have hsum := ExcessUse.sum_changeValues_add_addedToFee h.use_eq
  have hdeducted : (q.residualContext s.exactNotes s.use.mode).deducted = q.excess s.exactNotes :=
    rfl
  unfold valueOf paid ResidualContext.residualOf
  rw [hdeducted]
  omega

/-- Selected inputs with at least the least value have a proposal. The balance of the proposal has
the change values of the use of the excess, and the fee `q.paid lists s`. -/
theorem exists_proposal? (h : q.IsSelection lists s)
    (hle : (q.leastValue : Int) ≤ q.valueOf lists s) :
    ∃ P, q.proposal? lists s = some P ∧ P.candidate = q.candidateOf lists s ∧
      P.changeMode = s.use.mode ∧ P.balance.changeValues.map Zatoshis.val = s.use.changeValues ∧
      P.balance.feePaid.val = q.paid lists s := by
  have heq := h.sumClasses_totals_eq
  have hrange := h.inRange
  have hbounds : q.paid lists s ≤ MAX_MONEY ∧ ∀ v ∈ s.use.changeValues, v ≤ MAX_MONEY :=
    ⟨by omega, fun v hv => by
      have := ListNat.le_sum_of_mem hv
      omega⟩
  have hbalance : q.balance? lists s = some (RuleV1Result.toBalance
      { changeValues := s.use.changeValues, feePaid := q.paid lists s } hbounds.1 hbounds.2) :=
    dite_eq_left hbounds
  refine ⟨_, by rw [proposal?, hbalance]; rfl, rfl, rfl, ?_, rfl⟩
  exact RuleV1Result.toBalance_changeValues _ hbounds.1 hbounds.2

end IsSelection

end ClassRequest

end InputSelection
