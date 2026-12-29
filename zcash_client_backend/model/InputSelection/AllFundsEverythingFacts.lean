import InputSelection.AllFundsEverything

/-!
# The outcomes of the function for a request for everything

This module holds the theorems on the outcomes of the function for a request for everything
(`AllFundsRequest.everything`), under the assumptions of `AllFundsRequest.Assumptions`:

* the function returns a failure with a reason exactly when the statement of the reason holds
  (`AllFundsRequest.everything_eq_failure_iff`). The statements (`AllFundsRequest.EverythingStates`)
  exclude each other: the statement of a reason has the negation of the statements before it;
* a proposal of the function answers the request, and its inputs are all eligible inputs of the view
  (`AllFundsRequest.everything_isAnswer`);
* there is a proposal exactly when no report has an input worth more than the floor of its class
  (`AllFundsRequest.EveryInputQualifies`), there is an eligible input, and the candidate of all
  eligible inputs is admissible (`AllFundsRequest.exists_everything_eq_result_iff`);
* the function returns a proposal, exactly one reason, or the error of the fee rule
  (`AllFundsRequest.everything_cases`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- What a reason states for a request for everything. The argument `q` is the request, `reports` is
the reports of storage, `lists` is the lists, and the last argument is the reason. The proposition
is the statement of the reason, with the conditions under which no earlier reason applies. Each
constructor is the statement of one reason. Here, every input qualifies when
`AllFundsRequest.EveryInputQualifies` holds: no report has an input worth more than the floor of its
class. -/
inductive EverythingStates (q : AllFundsRequest) (reports : EverythingReports)
    (lists : SearchLists) : AllFundsReason → Prop where
  /-- Some reported input is worth more than the floor of its class. The reason has the classes with
  such an input, with the numbers that storage reports for them. It also has the value pools that
  the spend policy permits, that are not usable, and that have a note worth more than the floor of
  its class, with their numbers. -/
  | inputsDoNotQualify (hinputs : ¬ q.EveryInputQualifies reports) :
      EverythingStates q reports lists (.inputsDoNotQualify (q.unqualifiedInputs reports)
        (q.ephemeralOutputs reports) (q.excludedOutputs reports) (q.notUsableNotes reports))
  /-- Every input qualifies, and no named input class has an eligible input. -/
  | noEligibleInput (hinputs : q.EveryInputQualifies reports)
      (hzero : ∀ k, q.eligibleCounts lists k = 0) :
      EverythingStates q reports lists .noEligibleInput
  /-- Every input qualifies, there is an eligible input, and the numbers of eligible inputs do not
  satisfy the bound of the request. -/
  | outsidePathBound (hinputs : q.EveryInputQualifies reports)
      (hsome : ∃ k, 0 < q.eligibleCounts lists k)
      (hbound : q.pathBound.holds (q.eligibleCounts lists) = false) :
      EverythingStates q reports lists .outsidePathBound
  /-- Every input qualifies, there is an eligible input, the numbers of eligible inputs satisfy the
  bound of the request, and `limit` is the first limit that their layout breaks. -/
  | limitExceeded {limit : Limit} (hinputs : q.EveryInputQualifies reports)
      (hsome : ∃ k, 0 < q.eligibleCounts lists k)
      (hbound : q.pathBound.holds (q.eligibleCounts lists) = true)
      (hbreak : q.context.limits.firstBreak? q.context.layout
        (q.layoutOf (q.eligibleCounts lists)) = some limit) :
      EverythingStates q reports lists (.limitExceeded limit)
  /-- Every input qualifies, there is an eligible input, the numbers of eligible inputs are within
  the limits of the request, their mode fee is at most `MAX_MONEY`, and `missing` is positive and is
  the least residual of the request less the residual of the candidate of all eligible inputs. -/
  | valueMissing {missing : Nat} (hinputs : q.EveryInputQualifies reports)
      (hsome : ∃ k, 0 < q.eligibleCounts lists k)
      (hwithin : q.withinLimits (q.eligibleCounts lists) = true)
      (hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY)
      (hmissing : (missing : Int) =
        q.leastResidual - q.residualOf (q.candidateOf lists (q.eligibleCounts lists)))
      (hpos : 0 < missing) :
      EverythingStates q reports lists (.valueMissing missing)

variable {q : AllFundsRequest} {reports : EverythingReports} {lists : SearchLists} {v : WalletView}

/-! ## The reasons that need no fee -/

/-- No reason that needs no fee applies exactly when every input qualifies
(`AllFundsRequest.EveryInputQualifies`), there is an eligible input, and the numbers of eligible
inputs are within the limits of the request. -/
theorem everythingReason?_eq_none_iff :
    q.everythingReason? reports lists = none ↔ q.EveryInputQualifies reports ∧
      (∃ k, 0 < q.eligibleCounts lists k) ∧ q.withinLimits (q.eligibleCounts lists) = true := by
  unfold everythingReason?
  rw [withinLimits_eq_true_iff]
  split
  next h => exact ⟨fun h' => (nomatch h'), fun h' => absurd h'.1 h⟩
  next hinputs =>
    split
    next hzero =>
      exact ⟨fun h' => (nomatch h'), fun ⟨_, ⟨k, hk⟩, _⟩ =>
        absurd (hzero k) (Nat.pos_iff_ne_zero.mp hk)⟩
    next hsome =>
      obtain ⟨k, hk⟩ := Decidable.not_forall.mp hsome
      split
      next hbound =>
        exact ⟨fun h' => (nomatch h'), fun h' =>
          absurd (hbound.symm.trans h'.2.2.2) Bool.false_ne_true⟩
      next hbound =>
        rw [Option.map_eq_none_iff, Limits.firstBreak?_eq_none_iff]
        exact ⟨fun h => ⟨Decidable.not_not.mp hinputs, ⟨k, Nat.pos_of_ne_zero hk⟩, h,
          (Bool.not_eq_false _).mp hbound⟩, fun h => h.2.2.1⟩

/-- A reason that needs no fee has its statement. If `q.everythingReason? reports lists` holds
`reason`, then `AllFundsRequest.EverythingStates` holds for `reason`. -/
theorem everythingStates_of_everythingReason?_eq_some {reason : AllFundsReason}
    (h : q.everythingReason? reports lists = some reason) :
    q.EverythingStates reports lists reason := by
  unfold everythingReason? at h
  split at h
  next hinputs =>
    cases h
    exact .inputsDoNotQualify hinputs
  next hinputs =>
    have hinputs := Decidable.not_not.mp hinputs
    split at h
    next hzero =>
      cases h
      exact .noEligibleInput hinputs hzero
    next hsome =>
      obtain ⟨k, hk⟩ := Decidable.not_forall.mp hsome
      have hsome : ∃ k, 0 < q.eligibleCounts lists k := ⟨k, Nat.pos_of_ne_zero hk⟩
      split at h
      next hbound =>
        cases h
        exact .outsidePathBound hinputs hsome hbound
      next hbound =>
        obtain ⟨limit, hbreak, hreason⟩ := Option.map_eq_some_iff.mp h
        cases hreason
        exact .limitExceeded hinputs hsome ((Bool.not_eq_false _).mp hbound) hbreak

/-- The price of all eligible inputs. Under the assumptions, let the numbers of eligible inputs have
a mode fee of at most `MAX_MONEY`. Then the price of these numbers is their residual, and no error.
-/
theorem price_eligibleCounts (ha : q.Assumptions lists v)
    (hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY) :
    q.price lists (q.eligibleCounts lists) = .ok
      { counts := q.eligibleCounts lists
        residual := q.residualOf (q.candidateOf lists (q.eligibleCounts lists)) } :=
  (price_eq_ok_iff _ _).mpr ⟨rfl, hfee, sumClasses_candidateOf_le_maxMoney ha.agrees ha.passesRange
    fun _ => mem_classes_of_eligibleCounts_pos, rfl⟩

/-- The function without a reason that needs no fee. Under the assumptions, let every input qualify
(`AllFundsRequest.EveryInputQualifies`), let there be an eligible input, let the numbers of eligible
inputs be within the limits of the request, and let their mode fee be at most `MAX_MONEY`. Then the
outcome of the function is that of the choice of all eligible inputs. -/
theorem everything_eq_choiceOutcome (ha : q.Assumptions lists v)
    (hinputs : q.EveryInputQualifies reports) (hsome : ∃ k, 0 < q.eligibleCounts lists k)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true)
    (hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY) :
    q.everything reports lists = .ok (q.choiceOutcome lists
      { counts := q.eligibleCounts lists
        residual := q.residualOf (q.candidateOf lists (q.eligibleCounts lists)) }) := by
  rw [everything, ite_eq_left ha.passesRange,
    everythingReason?_eq_none_iff.mpr ⟨hinputs, hsome, hwithin⟩, price_eligibleCounts ha hfee]

/-! ## The outcomes -/

/-- The function returns a reason exactly when the statement of the reason holds.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request.

Conclusion: the function returns the failure with the reason `reason` exactly when
`AllFundsRequest.EverythingStates` holds for `reason`. -/
theorem everything_eq_failure_iff (ha : q.Assumptions lists v) (reason : AllFundsReason) :
    q.everything reports lists = .ok (.failure (some reason)) ↔
      q.EverythingStates reports lists reason := by
  constructor
  · intro h
    cases hreason : q.everythingReason? reports lists with
    | some reason' =>
      rw [everything, ite_eq_left ha.passesRange, hreason] at h
      cases h
      exact everythingStates_of_everythingReason?_eq_some hreason
    | none =>
      obtain ⟨hinputs, hsome, hwithin⟩ := everythingReason?_eq_none_iff.mp hreason
      cases hprice : q.price lists (q.eligibleCounts lists) with
      | error e =>
        rw [everything, ite_eq_left ha.passesRange, hreason] at h
        dsimp only at h
        rw [hprice] at h
        nomatch h
      | ok c =>
        obtain ⟨hcounts, hfee, _, _⟩ := (price_eq_ok_iff _ _).mp hprice
        rw [hcounts] at hfee
        rw [everything_eq_choiceOutcome ha hinputs hsome hwithin hfee, Except.ok.injEq] at h
        rcases choiceOutcome_cases ha.preconditions (price_eligibleCounts ha hfee) hwithin
            (fun _ => mem_classes_of_eligibleCounts_pos) with
          ⟨P, _, _, hout⟩ | ⟨missing, hmissing, hpos, _, hout⟩
        · nomatch hout.symm.trans h
        · cases hout.symm.trans h
          exact .valueMissing hinputs hsome hwithin hfee hmissing hpos
  · intro h
    have hreturns : ∀ reason', q.everythingReason? reports lists = some reason' →
        q.everything reports lists = .ok (.failure (some reason')) := fun reason' hreason => by
      rw [everything, ite_eq_left ha.passesRange, hreason]
    cases h with
    | inputsDoNotQualify hinputs =>
      exact hreturns _ (by rw [everythingReason?, ite_eq_left hinputs])
    | noEligibleInput hinputs hzero =>
      exact hreturns _ (by
        rw [everythingReason?, ite_eq_right (Decidable.not_not.mpr hinputs), ite_eq_left hzero])
    | outsidePathBound hinputs hsome hbound =>
      obtain ⟨k, hk⟩ := hsome
      exact hreturns _ (by
        rw [everythingReason?, ite_eq_right (Decidable.not_not.mpr hinputs),
          ite_eq_right fun hzero => Nat.pos_iff_ne_zero.mp hk (hzero k), ite_eq_left hbound])
    | limitExceeded hinputs hsome hbound hbreak =>
      obtain ⟨k, hk⟩ := hsome
      exact hreturns _ (by
        rw [everythingReason?, ite_eq_right (Decidable.not_not.mpr hinputs),
          ite_eq_right fun hzero => Nat.pos_iff_ne_zero.mp hk (hzero k),
          ite_eq_right ((Bool.not_eq_false _).mpr hbound), hbreak]
        rfl)
    | valueMissing hinputs hsome hwithin hfee hmissing hpos =>
      rw [everything_eq_choiceOutcome ha hinputs hsome hwithin hfee]
      rcases choiceOutcome_cases ha.preconditions (price_eligibleCounts ha hfee) hwithin
          (fun _ => mem_classes_of_eligibleCounts_pos) with
        ⟨_, hle, _, _⟩ | ⟨missing', hmissing', _, _, hout⟩
      · dsimp only at hle
        omega
      · dsimp only at hmissing'
        rw [hout, show missing' = _ from Int.ofNat_inj.mp (hmissing'.trans hmissing.symm)]

/-- A proposal of the function answers the request and spends every eligible input.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; and the function returns the proposal `P`.

Conclusion: every input qualifies (`AllFundsRequest.EveryInputQualifies`); `P` has the facts of
`AllFundsRequest.IsAnswer` for some residual `r`; the spend counts of its candidate are the numbers
of eligible inputs; and `P` spends every eligible note of the view in a named value pool and every
eligible output of the view of a source class. -/
theorem everything_isAnswer (ha : q.Assumptions lists v) {P : Proposal}
    (h : q.everything reports lists = .ok (.result P)) :
    q.EveryInputQualifies reports ∧ (∃ r, q.IsAnswer lists v P r) ∧
      P.candidate.counts = q.eligibleCounts lists ∧
      (∀ x note, q.namedPool x = true → note ∈ (v x).eligibleFor q.locks q.params.floor →
        note ∈ P.notes x) ∧
      ∀ o, q.params.sourceClasses o.cls = true → o ∈ q.locks.classes.flatMap v.outputs →
        q.params.outputFloor o.cls < o.value → o ∈ P.attempt.outputs := by
  cases hreason : q.everythingReason? reports lists with
  | some reason =>
    rw [everything, ite_eq_left ha.passesRange, hreason] at h
    nomatch h
  | none =>
    obtain ⟨hinputs, hsome, hwithin⟩ := everythingReason?_eq_none_iff.mp hreason
    rw [everything, ite_eq_left ha.passesRange, hreason] at h
    dsimp only at h
    split at h
    next => nomatch h
    next c hprice =>
      have hclasses : ∀ k, 0 < q.eligibleCounts lists k → k ∈ q.classes := fun _ =>
        mem_classes_of_eligibleCounts_pos
      rcases choiceOutcome_cases ha.preconditions hprice hwithin hclasses with
        ⟨P', _, hfinish, hout⟩ | ⟨_, _, _, _, hout⟩
      · rw [hout] at h
        cases h
        obtain ⟨_, hanswer, hcounts⟩ := isAnswer_of_finish ha.preconditions ha.agrees hprice hwithin
          hsome hclasses (le_lengths_of_withinLimits ha.agrees ha.validEstimate
            ha.coversTransparentInputs ha.classSize_pos (fun _ => Nat.le_refl _) hwithin) hfinish
        obtain ⟨hnotes, houtputs⟩ := mem_first_of_withinLimits ha hwithin
        refine ⟨hinputs, ⟨_, hanswer⟩, hcounts, ?_, ?_⟩
        · rw [hanswer.notes_eq, hcounts]
          exact hnotes
        · rw [hanswer.outputs_eq, hcounts]
          exact houtputs
      · rw [hout] at h
        nomatch h

/-- When there is a proposal.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request.

Conclusion: the function returns a proposal exactly when every input qualifies
(`AllFundsRequest.EveryInputQualifies`), there is an eligible input, and the candidate of all
eligible inputs is admissible at some residual. -/
theorem exists_everything_eq_result_iff (ha : q.Assumptions lists v) :
    (∃ P, q.everything reports lists = .ok (.result P)) ↔ q.EveryInputQualifies reports ∧
      (∃ k, 0 < q.eligibleCounts lists k) ∧
      ∃ r, q.AdmissibleAt (q.candidateOf lists (q.eligibleCounts lists)) r := by
  constructor
  · intro ⟨P, h⟩
    obtain ⟨hinputs, ⟨r, hanswer⟩, hcounts, _⟩ := everything_isAnswer ha h
    have hwithin : q.withinLimits (q.eligibleCounts lists) = true :=
      hcounts ▸ hanswer.admissible.withinLimits
    have hcandidate : P.candidate = q.candidateOf lists (q.eligibleCounts lists) := by
      rw [Proposal.candidate, hanswer.notes_eq, hanswer.outputs_eq, hcounts]
      exact ofNotes_first_eq_candidateOf (fun _ => mem_classes_of_eligibleCounts_pos)
        (le_lengths_of_withinLimits ha.agrees ha.validEstimate ha.coversTransparentInputs
          ha.classSize_pos (fun _ => Nat.le_refl _) hwithin)
    exact ⟨hinputs, hcounts ▸ hanswer.exists_input, r, hcandidate ▸ hanswer.admissible⟩
  · intro ⟨hinputs, hsome, r, hadm⟩
    obtain ⟨b, _, _, hpaid⟩ := hadm.delivers
    have hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY :=
      Nat.le_trans (Nat.le_of_eq hpaid.symm) b.feePaid.le_max
    obtain ⟨hr, hle⟩ := hadm.residualOf_eq
    rcases choiceOutcome_cases ha.preconditions (price_eligibleCounts ha hfee) hadm.withinLimits
        (fun _ => mem_classes_of_eligibleCounts_pos) with
      ⟨P, _, _, hout⟩ | ⟨_, hmissing, hpos, _, _⟩
    · exact ⟨P, by
        rw [everything_eq_choiceOutcome ha hinputs hsome hadm.withinLimits hfee, hout]⟩
    · dsimp only at hmissing
      omega

/-- The outcomes of the function.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request.

Conclusion: the function returns a proposal, or a failure with one reason, or the error of the fee
rule. In the last case, the mode fee for all eligible inputs exceeds `MAX_MONEY`. -/
theorem everything_cases (ha : q.Assumptions lists v) :
    (∃ P, q.everything reports lists = .ok (.result P)) ∨
      (∃ reason, q.everything reports lists = .ok (.failure (some reason))) ∨
      (q.everything reports lists = .ok (.error .feeUnavailable) ∧
        MAX_MONEY < q.modeFee (q.eligibleCounts lists)) := by
  cases hreason : q.everythingReason? reports lists with
  | some reason =>
    exact Or.inr (Or.inl ⟨reason, (everything_eq_failure_iff ha reason).mpr
      (everythingStates_of_everythingReason?_eq_some hreason)⟩)
  | none =>
    obtain ⟨hinputs, hsome, hwithin⟩ := everythingReason?_eq_none_iff.mp hreason
    by_cases hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY
    · rw [everything_eq_choiceOutcome ha hinputs hsome hwithin hfee]
      rcases choiceOutcome_cases ha.preconditions (price_eligibleCounts ha hfee) hwithin
          (fun _ => mem_classes_of_eligibleCounts_pos) with
        ⟨P, _, _, hout⟩ | ⟨missing, _, _, _, hout⟩
      · exact Or.inl ⟨P, by rw [hout]⟩
      · exact Or.inr (Or.inl ⟨_, by rw [hout]⟩)
    · have hlt := Nat.lt_of_not_le hfee
      refine Or.inr (Or.inr ⟨?_, hlt⟩)
      rw [everything, ite_eq_left ha.passesRange, hreason]
      dsimp only
      rw [show q.price lists (q.eligibleCounts lists) = .error .feeUnavailable from
        price_eq_feeUnavailable hlt]

end AllFundsRequest

end InputSelection
