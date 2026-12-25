import InputSelection.ClassStages

/-!
# The outcomes of a request by class

This module holds the theorems on the outcomes of the function for a request by class
(`ClassRequest.outcome`), under the assumptions of `ClassRequest.Assumptions`:

* the function returns a proposal, the failure with a reason whose statement holds, or the error of
  the fee rule (`ClassRequest.outcome_cases_states`);
* the function returns the failure with a reason exactly when the statement of the reason holds
  (`ClassRequest.outcome_eq_failure_iff`);
* the function returns a proposal, the failure with exactly one reason, or the error of the fee rule
  (`ClassRequest.outcome_cases`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {notes : Pool → List Note}
  {use : ExcessUse} {reports : EverythingReports}

/-! ## The outcomes -/

/-- When no reason applies before the selections and the first selection fails, the function goes on
to the second stage. -/
theorem step_eq_secondStage (ha : q.Assumptions lists v)
    (hpasses : q.PassesBeforeSelection reports lists) (hfirst : q.FirstSelectionFails lists) :
    q.step reports lists = q.secondStage lists := by
  rcases firstStage_cases ha with ⟨_, _, _, _, hnot⟩ | ⟨hstage, _⟩ | ⟨_, hnot⟩
  · exact absurd hfirst hnot
  · simp only [step, reasonBeforeSelection?_eq_none_iff.mpr hpasses, hstage]
  · exact absurd hfirst hnot

/-- Selected inputs with at least the least value have a proposal as their outcome. -/
theorem IsSelection.exists_stepOutcome_eq {s : SelectedInputs} (h : q.IsSelection lists s)
    (hle : (q.leastValue : Int) ≤ q.valueOf lists s) :
    ∃ P, q.stepOutcome lists (.selected s) = .result P ∧ q.proposal? lists s = some P := by
  obtain ⟨P, hP, _⟩ := h.exists_proposal? hle
  exact ⟨P, by rw [stepOutcome, ite_eq_left hle, hP], hP⟩

/-- The outcomes of the function.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`).

Conclusion: the function returns a proposal, which is that of selected inputs with the facts of
`ClassRequest.IsSelection` and with at least the least value; or the failure with a reason whose
statement holds; or the error of the fee rule. In particular, a failure has a reason. -/
theorem outcome_cases_states (ha : q.Assumptions lists v) (reports : EverythingReports) :
    (∃ s P, q.outcome reports lists = .ok (.result P) ∧ q.IsSelection lists s ∧
        (q.leastValue : Int) ≤ q.valueOf lists s ∧ q.proposal? lists s = some P) ∨
      (∃ reason, q.outcome reports lists = .ok (.failure (some reason)) ∧
        q.ClassStates reports lists reason) ∨
      q.outcome reports lists = .ok (.error .feeUnavailable) := by
  rw [outcome_eq_stepOutcome ha]
  cases hbefore : q.reasonBeforeSelection? reports lists with
  | some reason =>
    have hstep : q.step reports lists = .failure (some reason) := by simp only [step, hbefore]
    exact Or.inr (Or.inl ⟨reason, by rw [hstep]; rfl,
      classStates_of_reasonBeforeSelection? hbefore⟩)
  | none =>
    have hpasses := reasonBeforeSelection?_eq_none_iff.mp hbefore
    rcases firstStage_cases ha with ⟨s, hstage, hs, hle, _⟩ | ⟨_, hfirst⟩ | ⟨hstage, _⟩
    · have hstep : q.step reports lists = .selected s := by simp only [step, hbefore, hstage]
      obtain ⟨P, hP, hproposal⟩ := hs.exists_stepOutcome_eq hle
      exact Or.inl ⟨s, P, by rw [hstep, hP], hs, hle, hproposal⟩
    · rw [step_eq_secondStage ha hpasses hfirst]
      rcases secondStage_cases ha hpasses hfirst with
        ⟨reason, hstage, hstates⟩ | ⟨_, _, c, s, hstage, hs, hsecond, hfits, hkept, hvalue⟩ | hstage
      · exact Or.inr (Or.inl ⟨reason, by rw [hstage]; rfl, hstates⟩)
      · by_cases hle : (q.leastValue : Int) ≤ q.valueOf lists s
        · obtain ⟨P, hP, hproposal⟩ := hs.exists_stepOutcome_eq hle
          exact Or.inl ⟨s, P, by rw [hstage, hP], hs, hle, hproposal⟩
        · refine Or.inr (Or.inl ⟨_, by rw [hstage, stepOutcome, ite_eq_right hle], ?_⟩)
          exact .valueMissing hpasses hfirst hsecond hfits hkept (by omega) (by omega)
      · exact Or.inr (Or.inr (by rw [hstage]; rfl))
    · have hstep : q.step reports lists = .error .feeUnavailable := by
        simp only [step, hbefore, hstage]
      exact Or.inr (Or.inr (by rw [hstep]; rfl))

/-- The function returns the failure with a reason exactly when the statement of the reason holds.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`).

Conclusion: the function returns the failure with the reason `reason` exactly when
`ClassRequest.ClassStates` holds for `reason`. -/
theorem outcome_eq_failure_iff (ha : q.Assumptions lists v) (reason : ClassReason) :
    q.outcome reports lists = .ok (.failure (some reason)) ↔
      q.ClassStates reports lists reason := by
  constructor
  · intro h
    rcases outcome_cases_states ha reports with ⟨_, _, hout, _⟩ | ⟨_, hout, hstates⟩ | hout
    · nomatch hout.symm.trans h
    · cases hout.symm.trans h
      exact hstates
    · nomatch hout.symm.trans h
  · intro h
    rw [outcome_eq_stepOutcome ha]
    have hearly : ∀ reason', q.reasonBeforeSelection? reports lists = some reason' →
        q.stepOutcome lists (q.step reports lists) = .failure (some reason') := fun _ hbefore => by
      simp only [step, hbefore, stepOutcome]
    have hlate : ∀ reason', q.PassesBeforeSelection reports lists → q.FirstSelectionFails lists →
        q.secondStage lists = .failure (some reason') →
          q.stepOutcome lists (q.step reports lists) = .failure (some reason') :=
      fun _ hpasses hfirst hstage => by
        rw [step_eq_secondStage ha hpasses hfirst, hstage]
        rfl
    refine congrArg Except.ok ?_
    cases h with
    | inputsDoNotQualify hinputs =>
      exact hearly _ (by rw [reasonBeforeSelection?, ite_eq_left hinputs])
    | exactAmountMissing hinputs hmissing hbefore =>
      refine hearly _ ?_
      rw [reasonBeforeSelection?, ite_eq_right (Decidable.not_not.mpr hinputs),
        (Pool.first?_eq_some_iff _ _).mpr ⟨decide_eq_true hmissing, fun y hy =>
          decide_eq_false (Nat.not_lt_of_le (hbefore y hy))⟩]
    | noEligibleInput hinputs hamount hzero =>
      refine hearly _ ?_
      rw [reasonBeforeSelection?, ite_eq_right (Decidable.not_not.mpr hinputs),
        (Pool.first?_eq_none_iff _).mpr fun x => decide_eq_false (by
          rw [hamount x]
          exact Nat.not_lt_zero _)]
      exact ite_eq_left ⟨hamount, hzero⟩
    | @exactAmountOverCap hpasses hfirst x limit hworth hbefore hbreak =>
      refine hlate _ hpasses hfirst ?_
      have hnone := fewestNotesWorth?_eq_none_iff.mpr hworth
      have hfind : (Pool.first? fun x => (fewestNotesWorth? (q.exactAmount x)
          (lists.eligibleByValue q.params q.locks x)).isNone) = some x :=
        (Pool.first?_eq_some_iff _ x).mpr ⟨by rw [hnone]; rfl, fun y hy => by
          cases hy' : fewestNotesWorth? (q.exactAmount y)
              (lists.eligibleByValue q.params q.locks y) with
          | none =>
            exact absurd (hbefore y hy) (Nat.not_le_of_lt (fewestNotesWorth?_eq_none_iff.mp hy'))
          | some _ => rfl⟩
      rw [secondStage, exactNotes?_eq_none_iff.mpr ⟨x, hnone⟩]
      dsimp only
      rw [overCapReason?, hfind, Option.bind_some, hbreak]
      rfl
    | changeRefused hpasses hfirst hnotes hrefused =>
      exact hlate _ hpasses hfirst (by simp only [secondStage, hnotes, hrefused])
    | @fixedInputsOverLimit hpasses hfirst notes use hsecond limit hfixed hbreak =>
      refine hlate _ hpasses hfirst (hsecond.secondStage_eq.trans ?_)
      let s := q.secondSelection lists notes use.mode
      have hover : s.withinLimits s.fixed.counts = false := Bool.eq_false_iff.mpr fun hwithin => by
        have hnone := (Limits.firstBreak?_eq_none_iff ..).mpr
          ((s.withinLimits_eq_true_iff s.fixed.counts).mp hwithin).1
        nomatch hnone.symm.trans hbreak
      refine (ite_eq_left ⟨hfixed, hover⟩).trans ?_
      exact congrArg (fun limit? => ClassStep.failure (Option.map _ limit?)) hbreak
    | @oneInputOverLimit hpasses hfirst notes use hsecond limit k hfixed hnone hk hbreak =>
      refine hlate _ hpasses hfirst (hsecond.secondStage_eq.trans ?_)
      refine (ite_eq_right fun h => hfixed h.1).trans ?_
      rw [CountSelection.select_eq_none_iff.mpr hnone]
      dsimp only
      have hpos := (AllFundsRequest.of_firstOneInputClass?_eq_some hk).2.1
      rw [AllFundsRequest.noChoiceReason?, ite_eq_right fun hzero => Nat.ne_of_gt hpos (hzero k),
        hk]
      exact congrArg (fun limit? => ClassStep.failure
        (Option.map ClassReason.allFunds (Option.map _ limit?))) hbreak
    | @valueMissing hpasses hfirst notes use hsecond c missing hfits hkept hmissing hpos =>
      rw [step_eq_secondStage ha hpasses hfirst]
      have hstage : q.secondStage lists = .selected
          { exactNotes := notes
            use := use
            counts := fun k => c.counts k + q.everythingPart.eligibleCounts lists k } := by
        refine hsecond.secondStage_eq.trans ((ite_eq_right fun h => ?_).trans ?_)
        · exact Bool.false_ne_true (h.2.symm.trans (hfits h.1))
        · rw [hkept]
      rcases secondStage_cases ha hpasses hfirst with
        ⟨_, hstage', _⟩ | ⟨notes', use', c', s, hstage', _, hsecond', _, hkept', hvalue⟩ | hstage'
      · nomatch hstage.symm.trans hstage'
      · cases hsecond.notes_eq.symm.trans hsecond'.notes_eq
        cases hsecond.use_eq.symm.trans hsecond'.use_eq
        cases hkept.symm.trans hkept'
        rw [hstage', stepOutcome, ite_eq_right (by omega), hvalue,
          show (q.leastValue - c.residual).toNat = missing by omega]
      · nomatch hstage.symm.trans hstage'

/-- Under the assumptions, every request ends in a proposal, a failure with exactly one reason, or
the error of the fee rule.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`), among them that the request passes
its checks and the test of the range.

Conclusion: the function returns a proposal; or it returns the failure with a reason, and that
reason is the only one whose statement holds (`ClassRequest.ClassStates`); or it returns the error
of the fee rule. In the first and in the last case, no statement of a reason holds. -/
theorem outcome_cases (ha : q.Assumptions lists v) (reports : EverythingReports) :
    ((∃ P, q.outcome reports lists = .ok (.result P)) ∧
        ∀ reason, ¬ q.ClassStates reports lists reason) ∨
      (∃ reason, q.outcome reports lists = .ok (.failure (some reason)) ∧
        ∀ reason', q.ClassStates reports lists reason' ↔ reason' = reason) ∨
      (q.outcome reports lists = .ok (.error .feeUnavailable) ∧
        ∀ reason, ¬ q.ClassStates reports lists reason) := by
  have hiff := fun reason => outcome_eq_failure_iff (reports := reports) ha reason
  rcases outcome_cases_states ha reports with ⟨_, P, hout, _⟩ | ⟨reason, hout, hstates⟩ | hout
  · exact Or.inl ⟨⟨P, hout⟩, fun reason h => nomatch hout.symm.trans ((hiff reason).mpr h)⟩
  · refine Or.inr (Or.inl ⟨reason, hout, fun reason' => ⟨fun h => ?_, fun h => h ▸ hstates⟩⟩)
    cases hout.symm.trans ((hiff reason').mpr h)
    rfl
  · exact Or.inr (Or.inr ⟨hout, fun reason h => nomatch hout.symm.trans ((hiff reason).mpr h)⟩)

end ClassRequest

end InputSelection
