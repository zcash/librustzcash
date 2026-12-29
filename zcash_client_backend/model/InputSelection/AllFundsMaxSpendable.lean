import InputSelection.AllFundsNumbers
import InputSelection.AllFundsReasons
import InputSelection.RequestCheckOrder

/-!
# The function for the inputs that one transaction can spend

This module defines the function of the wallet for an all-funds request that asks for the inputs
that one transaction can spend (`AllFundsRequest.maxSpendable`). The function makes the test of the
range first. It then makes the selection, and returns the proposal of the kept choice, the reason
for which there is none, or an error. The proposal is the first proposal of the request: the wallet
can then split the change, and adds free inputs. The module `AllFundsFinal` has the function for the
whole request.

When the wallet takes no choice, no choice with at least one input is within the limits. The reason
is then the first that applies (`AllFundsRequest.noChoiceReason?`): no named input class has an
eligible input; no choice of one input satisfies the bound of the request; or the first limit that
the layout of a choice of one input breaks. When the wallet keeps a choice with a residual less than
the least residual, the reason is the value that is missing (`AllFundsRequest.valueReason?`).

The module holds these theorems, under the assumptions of `AllFundsRequest.Assumptions`:

* the function returns the proposal with the greatest residual, exactly one reason, or the error of
  the fee rule (`AllFundsRequest.maxSpendable_cases`);
* what each reason states: `AllFundsRequest.of_maxSpendable_eq_noEligibleInput`,
  `AllFundsRequest.of_maxSpendable_eq_outsidePathBound`,
  `AllFundsRequest.of_maxSpendable_eq_limitExceeded` and
  `AllFundsRequest.of_maxSpendable_eq_valueMissing`. The missing value is the least that is missing
  for a selection of eligible inputs with at least one input within the limits.

The function never returns the reason `inputsDoNotQualify`, for any request
(`AllFundsRequest.maxSpendable_ne_inputsDoNotQualify`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The function -/

/-- The first named input class of which one eligible input alone satisfies the bound of the
request. The argument `q` is the request, and `lists` is the lists. The classes are in the order of
`AllFundsRequest.classes`, and a class without an eligible input does not count. The result is
`none` when there is no such class. -/
def firstOneInputClass? (q : AllFundsRequest) (lists : SearchLists) : Option InputClass :=
  q.classes.find? fun k =>
    decide (0 < q.eligibleCounts lists k) && q.pathBound.holds (SpendCounts.single k 1)

/-- The reason when the wallet takes no choice. The argument `q` is the request, and `lists` is the
lists. The result is the first of these reasons that applies. When no named input class has an
eligible input, it is `noEligibleInput`. When no choice of one input satisfies the bound of the
request, it is `outsidePathBound`. Otherwise it is the first limit that the layout of the choice of
one input of `q.firstOneInputClass? lists` breaks, and `none` when that layout is within the limits.
For lists that agree with the view, the last case does not occur when the wallet takes no choice
(`AllFundsRequest.exists_noChoiceReason?_eq_some`). -/
def noChoiceReason? (q : AllFundsRequest) (lists : SearchLists) : Option AllFundsReason :=
  if ∀ k, q.eligibleCounts lists k = 0 then some .noEligibleInput
  else match q.firstOneInputClass? lists with
    | none => some .outsidePathBound
    | some k => (q.context.limits.firstBreak? q.context.layout
        (q.layoutOf (SpendCounts.single k 1))).map .limitExceeded

/-- The function for an all-funds request that asks for the inputs that one transaction can spend.
The argument `q` is the request, and `lists` is the lists. The result is the error
`inputsOutOfRange` when the lists fail the test of the range of the request
(`AllFundsRequest.passesRange`). Otherwise the wallet makes the selection. The outcome is the error
of the selection, the failure with the reason `q.noChoiceReason? lists` when the wallet takes no
choice, and otherwise the outcome for the kept choice (`AllFundsRequest.choiceOutcome`). A proposal
of the function is the first proposal of the request, before a split and free inputs.

The wallet makes the checks of the request before it calls the function, and the function does not
repeat them: the preconditions of the request (`AllFundsRequest.MeetsPreconditions`), and the
further checks that the doc of `MeetsPreconditions` names. One of these is the check for a send-max
to a transparent recipient under a spend policy that permits coinbase outputs alone. For such a
request the function would return `noEligibleInput`. The wallet returns the error of the check, and
not this reason. -/
def maxSpendable (q : AllFundsRequest) (lists : SearchLists) :
    Except RequestError (ProposalOutcome AllFundsReason) :=
  if q.passesRange lists = true then
    .ok (match q.select lists with
      | .error e => .error e
      | .ok none => .failure (q.noChoiceReason? lists)
      | .ok (some c) => q.choiceOutcome lists c)
  else .error .inputsOutOfRange

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-! ## The reason when the wallet takes no choice -/

/-- The first class of which one eligible input alone satisfies the bound: it is a named class with
an eligible input, and one input of it satisfies the bound. -/
theorem of_firstOneInputClass?_eq_some {k : InputClass}
    (h : q.firstOneInputClass? lists = some k) :
    k ∈ q.classes ∧ 0 < q.eligibleCounts lists k ∧
      q.pathBound.holds (SpendCounts.single k 1) = true := by
  have hk := List.find?_some h
  rw [Bool.and_eq_true, decide_eq_true_iff] at hk
  exact ⟨List.mem_of_find?_eq_some h, hk⟩

/-- There is no such class exactly when no class with an eligible input satisfies the bound with one
input alone. -/
theorem firstOneInputClass?_eq_none_iff :
    q.firstOneInputClass? lists = none ↔
      ∀ k, 0 < q.eligibleCounts lists k → q.pathBound.holds (SpendCounts.single k 1) = false := by
  rw [firstOneInputClass?, List.find?_eq_none]
  constructor
  · intro h k hk
    refine Bool.eq_false_iff.mpr fun hholds => h k (mem_classes_of_eligibleCounts_pos hk) ?_
    rw [decide_eq_true hk, hholds]
    rfl
  · intro h k _ hk
    rw [Bool.and_eq_true, decide_eq_true_iff] at hk
    exact Bool.false_ne_true ((h k hk.1).symm.trans hk.2)

/-- The reasons of `q.noChoiceReason?`, with the case of each: no input class has an eligible input;
some input class has one, and no input class satisfies the bound with one eligible input alone; or
the layout of one input of the first class that does breaks the limit of the reason first. -/
theorem of_noChoiceReason?_eq_some {reason : AllFundsReason}
    (h : q.noChoiceReason? lists = some reason) :
    (reason = .noEligibleInput ∧ ∀ k, q.eligibleCounts lists k = 0) ∨
      (reason = .outsidePathBound ∧ (∃ k, 0 < q.eligibleCounts lists k) ∧
        q.firstOneInputClass? lists = none) ∨
      ∃ k limit, reason = .limitExceeded limit ∧ q.firstOneInputClass? lists = some k ∧
        q.context.limits.firstBreak? q.context.layout (q.layoutOf (SpendCounts.single k 1)) =
          some limit := by
  unfold noChoiceReason? at h
  split at h
  next hzero => exact Or.inl ⟨(Option.some.inj h).symm, hzero⟩
  next hsome =>
    obtain ⟨k, hk⟩ := Decidable.not_forall.mp hsome
    split at h
    next hfirst =>
      exact Or.inr (Or.inl ⟨(Option.some.inj h).symm, ⟨k, Nat.pos_of_ne_zero hk⟩, hfirst⟩)
    next j hj =>
      obtain ⟨limit, hlimit, hreason⟩ := Option.map_eq_some_iff.mp h
      exact Or.inr (Or.inr ⟨j, limit, hreason.symm, hj, hlimit⟩)

/-- When the wallet takes no choice, no choice with at least one input is within the limits.

Hypotheses: the lists agree with the view; the size estimate covers the spends and the transparent
inputs; the inputs of the source classes have a positive size; the selection ends without an error
and without a kept choice; and `counts` has at least one input, and at most as many inputs of each
class as are eligible.

Conclusion: `counts` is not within the limits of the request. -/
theorem withinLimits_eq_false_of_select_eq_none (hagree : lists.AgreesFor v q.params [q.locks])
    (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    (h : q.select lists = .ok none) {counts : SpendCounts} (hsome : ∃ k, 0 < counts k)
    (hle : ∀ k, counts k ≤ q.eligibleCounts lists k) : q.withinLimits counts = false := by
  exact Bool.eq_false_iff.mpr fun hwithin =>
    select_eq_none_iff_forall_not_choiceWithinLimits.mp h counts ⟨hsome,
      fun k hk => mem_classes_of_eligibleCounts_pos (Nat.lt_of_lt_of_le hk (hle k)),
      le_lengths_of_withinLimits hagree hvalid hcover hsize hle hwithin, hwithin⟩

/-- The spend counts of one eligible input are at most the numbers of eligible inputs. -/
theorem single_le_eligibleCounts {k : InputClass} (h : 0 < q.eligibleCounts lists k)
    (j : InputClass) : SpendCounts.single k 1 j ≤ q.eligibleCounts lists j := by
  by_cases hj : j = k
  · rw [hj, SpendCounts.single_self]
    exact h
  · rw [SpendCounts.single_of_ne hj]
    exact Nat.zero_le _

/-- Without a choice, there is a reason.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the selection ends without an
error and without a kept choice.

Conclusion: `q.noChoiceReason? lists` holds a reason. -/
theorem exists_noChoiceReason?_eq_some (ha : q.Assumptions lists v)
    (h : q.select lists = .ok none) : ∃ reason, q.noChoiceReason? lists = some reason := by
  unfold noChoiceReason?
  split
  next => exact ⟨_, rfl⟩
  next =>
    split
    next => exact ⟨_, rfl⟩
    next k hk =>
      obtain ⟨_, hpos, hholds⟩ := of_firstOneInputClass?_eq_some hk
      have hbreak := withinLimits_eq_false_of_select_eq_none ha.agrees
        ha.validEstimate ha.coversTransparentInputs ha.classSize_pos h
        ⟨k, Nat.lt_of_lt_of_eq Nat.one_pos (SpendCounts.single_self k 1).symm⟩
        (single_le_eligibleCounts hpos)
      cases hfirst : q.context.limits.firstBreak? q.context.layout
          (q.layoutOf (SpendCounts.single k 1)) with
      | some limit => exact ⟨_, rfl⟩
      | none =>
        exact absurd ((q.withinLimits_eq_true_iff _).mpr
          ⟨(Limits.firstBreak?_eq_none_iff ..).mp hfirst, hholds⟩) (Bool.eq_false_iff.mp hbreak)

/-! ## The outcomes of the function -/

/-- The function returns the proposal `P` exactly when the lists pass the test of the range of the
request and `P` is the proposal with the greatest residual (`AllFundsRequest.greatestProposal`). -/
theorem maxSpendable_eq_result_iff (P : Proposal) :
    q.maxSpendable lists = .ok (.result P) ↔
      q.passesRange lists = true ∧ q.greatestProposal lists = .ok (some P) := by
  unfold maxSpendable greatestProposal
  by_cases hrange : q.passesRange lists = true
  · rw [ite_eq_left hrange, Except.ok.injEq]
    refine Iff.trans ?_ (and_iff_right hrange).symm
    cases hselect : q.select lists with
    | error e => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | ok kept =>
      cases kept with
      | none => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
      | some c =>
        dsimp only
        unfold choiceOutcome
        cases q.finish lists c with
        | error e => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
        | ok P? =>
          cases P? with
          | none => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
          | some P' => rw [ProposalOutcome.result.injEq, Except.ok.injEq, Option.some.injEq]
  · rw [ite_eq_right hrange]
    exact ⟨fun h => (nomatch h), fun h => absurd h.1 hrange⟩

/-- The failures of the function.

Hypotheses: the request meets its preconditions, and the function returns a failure with the reason
`reason`.

Conclusion: one of two statements holds. The wallet keeps no choice, and `reason` is
`q.noChoiceReason? lists`. Or the wallet keeps a choice `c`, and `reason` is the missing value of
`c`, which is positive. -/
theorem of_maxSpendable_eq_failure (hpre : q.MeetsPreconditions) {reason : Option AllFundsReason}
    (h : q.maxSpendable lists = .ok (.failure reason)) :
    (q.select lists = .ok none ∧ q.noChoiceReason? lists = reason) ∨
      ∃ c, ∃ missing : Nat, q.select lists = .ok (some c) ∧
        (missing : Int) = q.leastResidual - c.residual ∧ 0 < missing ∧
        reason = some (.valueMissing missing) := by
  unfold maxSpendable at h
  split at h
  next =>
    have h := Except.ok.inj h
    split at h
    next => nomatch h
    next hselect => exact Or.inl ⟨hselect, ProposalOutcome.failure.inj h⟩
    next c hselect =>
      obtain ⟨hprice, hwithin, _, hclasses, _⟩ := price_of_select_eq_some hselect
      rcases choiceOutcome_cases hpre hprice hwithin hclasses with
        ⟨P, _, _, hout⟩ | ⟨missing, hmissing, hpos, _, hout⟩
      · nomatch hout.symm.trans h
      · exact Or.inr ⟨c, missing, hselect, hmissing, hpos,
          (ProposalOutcome.failure.inj (hout.symm.trans h)).symm⟩
  next => nomatch h

/-- The outcomes of the function.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request.

Conclusion: the function returns the proposal with the greatest residual
(`AllFundsRequest.IsGreatest`), or a failure with one reason, or the error of the fee rule. In the
last case, the mode fee of some taken choice exceeds `MAX_MONEY`. -/
theorem maxSpendable_cases (ha : q.Assumptions lists v) :
    (∃ P r, q.maxSpendable lists = .ok (.result P) ∧ q.IsGreatest lists v P r) ∨
      (∃ reason, q.maxSpendable lists = .ok (.failure (some reason))) ∨
      (q.maxSpendable lists = .ok (.error .feeUnavailable) ∧
        ∃ counts ∈ q.takenChoices lists, MAX_MONEY < q.modeFee counts) := by
  cases hselect : q.select lists with
  | error e =>
    obtain ⟨rfl, hfee⟩ := eq_feeUnavailable_of_greatestProposal_eq_error (e := e) ha (by
      rw [greatestProposal, hselect])
    exact Or.inr (Or.inr ⟨by rw [maxSpendable, ite_eq_left ha.passesRange, hselect], hfee⟩)
  | ok kept =>
    cases kept with
    | none =>
      obtain ⟨reason, hreason⟩ := exists_noChoiceReason?_eq_some ha hselect
      exact Or.inr (Or.inl ⟨reason, by
        rw [maxSpendable, ite_eq_left ha.passesRange, hselect, ← hreason]⟩)
    | some c =>
      obtain ⟨hprice, hwithin, _, hclasses, _⟩ := price_of_select_eq_some hselect
      rcases choiceOutcome_cases ha.preconditions hprice hwithin hclasses with
        ⟨P, _, hfinish, hout⟩ | ⟨missing, _, _, _, hout⟩
      · obtain ⟨r, hP⟩ := greatestProposal_isGreatest ha (P := P) (by
          rw [greatestProposal, hselect]
          exact hfinish)
        exact Or.inl ⟨P, r, by rw [maxSpendable, ite_eq_left ha.passesRange, hselect, ← hout], hP⟩
      · exact Or.inr (Or.inl ⟨_, by
          rw [maxSpendable, ite_eq_left ha.passesRange, hselect, ← hout]⟩)

/-! ## What each reason states -/

/-- A reason other than a missing value.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`); the function returns a failure
with the reason `reason`; and `reason` is no missing value.

Conclusion: `reason` is `q.noChoiceReason? lists`, and no selection of eligible inputs of the view
with at least one input is within the limits of the request. -/
theorem of_maxSpendable_eq_failure_of_ne (ha : q.Assumptions lists v) {reason : AllFundsReason}
    (h : q.maxSpendable lists = .ok (.failure (some reason)))
    (hne : ∀ missing, reason ≠ .valueMissing missing) :
    q.noChoiceReason? lists = some reason ∧
      ∀ notes outputs, q.EligibleSelection v notes outputs →
        (∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) →
          q.withinLimits (Candidate.ofNotes notes outputs).counts = false := by
  rcases of_maxSpendable_eq_failure ha.preconditions h with
    ⟨hselect, hreason⟩ | ⟨_, missing, _, _, _, hreason⟩
  · refine ⟨hreason, fun notes outputs hs hsome => Bool.eq_false_iff.mpr fun hwithin => ?_⟩
    obtain ⟨_, hc, _⟩ := le_residual_of_select ha.agrees ha.validEstimate
      ha.coversTransparentInputs ha.classSize_pos hselect hs hsome hwithin
    nomatch hc
  · exact absurd (Option.some.inj hreason) (hne missing)

/-- The reason "no eligible input".

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the function returns a failure
with the reason `noEligibleInput`.

Conclusion: every input class has the number 0 of eligible inputs, and every selection of eligible
inputs of the view is empty. -/
theorem of_maxSpendable_eq_noEligibleInput (ha : q.Assumptions lists v)
    (h : q.maxSpendable lists = .ok (.failure (some .noEligibleInput))) :
    (∀ k, q.eligibleCounts lists k = 0) ∧
      ∀ notes outputs, q.EligibleSelection v notes outputs →
        ∀ k, (Candidate.ofNotes notes outputs).counts k = 0 := by
  obtain ⟨hreason, _⟩ := of_maxSpendable_eq_failure_of_ne ha h fun _ h => nomatch h
  have hzero : ∀ k, q.eligibleCounts lists k = 0 := by
    rcases of_noChoiceReason?_eq_some hreason with ⟨_, hzero⟩ | ⟨h, _⟩ | ⟨_, _, h, _⟩
    · exact hzero
    · nomatch h
    · nomatch h
  refine ⟨hzero, fun notes outputs hs k => Nat.eq_zero_of_not_pos fun hpos => ?_⟩
  exact Nat.lt_irrefl 0 (Nat.lt_of_lt_of_eq (hs.eligibleCounts_pos ha.agrees k hpos) (hzero k))

/-- The reason "outside the bound of the request".

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the function returns a failure
with the reason `outsidePathBound`.

Conclusion: some input class has an eligible input; for no input class with an eligible input, the
spend counts of one input of the class satisfy the bound; and no selection of eligible inputs of the
view with at least one input is within the limits of the request. -/
theorem of_maxSpendable_eq_outsidePathBound (ha : q.Assumptions lists v)
    (h : q.maxSpendable lists = .ok (.failure (some .outsidePathBound))) :
    (∃ k, 0 < q.eligibleCounts lists k) ∧
      (∀ k, 0 < q.eligibleCounts lists k →
        q.pathBound.holds (SpendCounts.single k 1) = false) ∧
      ∀ notes outputs, q.EligibleSelection v notes outputs →
        (∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) →
          q.withinLimits (Candidate.ofNotes notes outputs).counts = false := by
  obtain ⟨hreason, hnone⟩ := of_maxSpendable_eq_failure_of_ne ha h fun _ h => nomatch h
  rcases of_noChoiceReason?_eq_some hreason with ⟨h, _⟩ | ⟨_, hsome, hfirst⟩ | ⟨_, _, h, _⟩
  · nomatch h
  · exact ⟨hsome, firstOneInputClass?_eq_none_iff.mp hfirst, hnone⟩
  · nomatch h

/-- The reason "limit exceeded".

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the function returns a failure
with the reason `limitExceeded limit`.

Conclusion: there is a first named input class `k` with an eligible input whose spend counts of one
input satisfy the bound of the request. The layout of these spend counts breaks `limit`, and
respects every limit before it in the order of the tests. And no selection of eligible inputs of the
view with at least one input is within the limits of the request. -/
theorem of_maxSpendable_eq_limitExceeded (ha : q.Assumptions lists v) {limit : Limit}
    (h : q.maxSpendable lists = .ok (.failure (some (.limitExceeded limit)))) :
    (∃ k, q.firstOneInputClass? lists = some k ∧ 0 < q.eligibleCounts lists k ∧
        q.pathBound.holds (SpendCounts.single k 1) = true ∧
        ¬ q.context.limits.Respects q.context.layout (q.layoutOf (SpendCounts.single k 1)) limit ∧
        ∀ limit', Limit.Precedes limit' limit → q.context.limits.Respects q.context.layout
          (q.layoutOf (SpendCounts.single k 1)) limit') ∧
      ∀ notes outputs, q.EligibleSelection v notes outputs →
        (∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) →
          q.withinLimits (Candidate.ofNotes notes outputs).counts = false := by
  obtain ⟨hreason, hnone⟩ := of_maxSpendable_eq_failure_of_ne ha h fun _ h => nomatch h
  rcases of_noChoiceReason?_eq_some hreason with ⟨h, _⟩ | ⟨h, _⟩ | ⟨k, _, h, hk, hfirst⟩
  · nomatch h
  · nomatch h
  · cases h
    obtain ⟨_, hpos, hholds⟩ := of_firstOneInputClass?_eq_some hk
    exact ⟨⟨k, hk, hpos, hholds, Limits.not_respects_of_firstBreak?_eq_some hfirst,
      fun _ hprecedes => Limits.respects_of_precedes_of_firstBreak?_eq_some hfirst hprecedes⟩,
      hnone⟩

/-- The reason "value missing".

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the function returns a failure
with the reason `valueMissing missing`.

Conclusion: the wallet keeps a choice `c`, and `missing` is the least residual of the request less
the residual of `c`, and is positive. For every selection of eligible inputs of the view with at
least one input within the limits of the request, the least residual less the residual of the
selection is at least `missing`. The statement is about selections within the limits: more inputs in
several transactions can be worth enough. -/
theorem of_maxSpendable_eq_valueMissing (ha : q.Assumptions lists v) {missing : Nat}
    (h : q.maxSpendable lists = .ok (.failure (some (.valueMissing missing)))) :
    ∃ c, q.select lists = .ok (some c) ∧ (missing : Int) = q.leastResidual - c.residual ∧
      0 < missing ∧
      ∀ notes outputs, q.EligibleSelection v notes outputs →
        (∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) →
          q.withinLimits (Candidate.ofNotes notes outputs).counts = true →
            (missing : Int) ≤ q.leastResidual - q.residualOf (Candidate.ofNotes notes outputs) := by
  rcases of_maxSpendable_eq_failure ha.preconditions h with
    ⟨hselect, hreason⟩ | ⟨c, _, hselect, hmissing, hpos, hreason⟩
  · rcases of_noChoiceReason?_eq_some hreason with ⟨h, _⟩ | ⟨h, _⟩ | ⟨_, _, h, _⟩ <;> nomatch h
  · cases hreason
    refine ⟨c, hselect, hmissing, hpos, fun notes outputs hs hsome hwithin => ?_⟩
    obtain ⟨_, hc, hbound⟩ := le_residual_of_select ha.agrees ha.validEstimate
      ha.coversTransparentInputs ha.classSize_pos hselect hs hsome hwithin
    cases hc
    omega

/-- The function never returns the reason that inputs do not qualify, for any request: it reads no
report of storage on such inputs. -/
theorem maxSpendable_ne_inputsDoNotQualify (q : AllFundsRequest) (lists : SearchLists)
    (unqualified : List (InputClass × UnqualifiedInputs))
    (ephemeral : List (TransparentClass × UnqualifiedInputs))
    (excluded : List (TransparentClass × ExcludedOutputs))
    (notUsable : List (Pool × UnqualifiedInputs)) :
    q.maxSpendable lists ≠
      .ok (.failure (some (.inputsDoNotQualify unqualified ephemeral excluded notUsable))) := by
  intro h
  unfold maxSpendable at h
  split at h
  next =>
    have h := Except.ok.inj h
    split at h
    next => nomatch h
    next =>
      rcases of_noChoiceReason?_eq_some (ProposalOutcome.failure.inj h) with
        ⟨h, _⟩ | ⟨h, _⟩ | ⟨_, _, h, _⟩ <;> nomatch h
    next =>
      unfold choiceOutcome at h
      split at h
      next => nomatch h
      next => nomatch h
      next =>
        have h := ProposalOutcome.failure.inj h
        unfold valueReason? at h
        split at h <;> nomatch h
  next => nomatch h

end AllFundsRequest

end InputSelection
