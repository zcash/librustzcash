import InputSelection.ClassFinal

/-!
# The quote for a request by class

A quote is the amount that the transaction of a request by class would pay
(`ClassRequest.quote`). The wallet makes the checks and the stages of the request, as for a proposal
(`ClassRequest.checkedStep`). For selected inputs, the quote is the mode fee, and what the wallet
adds to the fee (`ClassRequest.paid`). That holds also when these inputs leave the output of the
request with less than its least value. The wallet can then show the fee of a request without a
proposal for this reason. Every other failure and every error is the outcome of the quote
(`QuoteOutcome`).

The quote is a natural number, and can exceed `MAX_MONEY`. The conversion to an amount is
`Zatoshis.ofNat?`: it returns the amount with exactly the value of the quote, or none. The public
function of the wallet returns an error of the request when there is no amount. The model does not
have that step.

The module holds these theorems:

* for a proposal, the quote is the fee that it pays (`ClassRequest.quote_eq_feePaid`), and the final
  proposal pays the same fee (`ClassRequest.quote_eq_feePaid_final`). The conversion of this quote
  returns the fee paid (`ClassRequest.ofNat?_quote_eq_feePaid`);
* for the failure with a missing value, the quote is the mode fee of the inputs of the second stage
  and what the table adds (`ClassRequest.quote_of_valueMissing`);
* for every other reason, the quote has the failure with the same reason
  (`ClassRequest.quote_of_failure`), and for an error of the fee rule, the same error
  (`ClassRequest.quote_of_error`);
* the quote is an error of the request exactly when the outcome is that error
  (`ClassRequest.quote_eq_requestError_iff`).

The theorems on a proposal and on a missing value need the assumptions of
`ClassRequest.Assumptions`. The other theorems need none.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The outcome of a quote for a request by class. -/
inductive QuoteOutcome where
  /-- The transaction would pay `amount` zatoshis. The amount is a natural number, and can exceed
  `MAX_MONEY`. -/
  | fee (amount : Nat)
  /-- There is no quote, for the reason `reason`. Under `ClassRequest.Assumptions`, the reason of
  `ClassRequest.quote` is present, and is not a missing value. -/
  | failure (reason : Option ClassReason)
  /-- The error `err` ends the request. -/
  | error (err : SearchError)
  deriving DecidableEq, Repr

namespace ClassRequest

/-! ## The function -/

/-- The quote for the value of the stages. The argument `q` is the request, `lists` is the lists,
and the last argument is the value. For selected inputs, the quote is what their transaction pays
(`ClassRequest.paid`). The wallet does not test the value of the output. A failure and an error stay
the same. -/
def stepQuote (q : ClassRequest) (lists : SearchLists) : ClassStep → QuoteOutcome
  | .selected s => .fee (q.paid lists s)
  | .failure reason => .failure reason
  | .error err => .error err

/-- The quote for a request by class. The argument `q` is the request, `reports` is the reports of
storage, and `lists` is the lists. The result is the error of a check or of the test of the range
(`ClassRequest.checkedStep`), and otherwise the quote for the value of the stages. -/
def quote (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    Except ClassRequestError QuoteOutcome :=
  (q.checkedStep reports lists).map (q.stepQuote lists)

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {P Q : Proposal}
  {reports : EverythingReports}

/-- An outcome and the quote come from the same value of the stages. When the function returns an
outcome, and no error of the request, some value `t` of the stages gives both. -/
theorem exists_step_of_outcome_eq_ok {o : ProposalOutcome ClassReason}
    (h : q.outcome reports lists = .ok o) :
    ∃ t, q.stepOutcome lists t = o ∧ q.quote reports lists = .ok (q.stepQuote lists t) := by
  unfold outcome at h
  unfold quote
  cases hstep : q.checkedStep reports lists with
  | error _ =>
    rw [hstep] at h
    nomatch h
  | ok t =>
    rw [hstep] at h
    exact ⟨t, Except.ok.inj h, rfl⟩

/-- Under the assumptions, the quote is that for the value of the stages. -/
theorem quote_eq_stepQuote (ha : q.Assumptions lists v) (reports : EverythingReports) :
    q.quote reports lists = .ok (q.stepQuote lists (q.step reports lists)) := by
  rw [quote, checkedStep_eq ha]
  rfl

/-! ## The quote of a proposal -/

/-- The quote of a proposal is the fee that it pays. Let the assumptions hold, and let the function
return the first proposal `P`. Then the quote is the fee of the balance of `P`. -/
theorem quote_eq_feePaid (ha : q.Assumptions lists v)
    (h : q.outcome reports lists = .ok (.result P)) :
    q.quote reports lists = .ok (.fee P.balance.feePaid.val) := by
  obtain ⟨_, s, hstep, hanswer⟩ := exists_isAnswer ha h
  obtain ⟨_, _, hfee, _⟩ := hanswer.balance
  rw [quote_eq_stepQuote ha, hstep, hfee, hanswer.candidate_eq]
  rfl

/-- The quote is the fee that the final proposal pays. Let the assumptions hold, and let the
function for the whole request return the proposal `Q`. Then the quote is the fee of the balance of
`Q`. So free inputs do not change the quote. -/
theorem quote_eq_feePaid_final (ha : q.Assumptions lists v)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) :
    q.quote reports lists = .ok (.fee Q.balance.feePaid.val) := by
  obtain ⟨P, _, _, hP, _, _, hfinal⟩ := exists_isFinal ha h
  rw [hfinal.balance_eq]
  exact quote_eq_feePaid ha hP

/-- The quote of a proposal is an amount: the conversion of its value returns the fee paid. The
hypotheses are those of `ClassRequest.quote_eq_feePaid_final`. -/
theorem ofNat?_quote_eq_feePaid (ha : q.Assumptions lists v)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) : ∃ amount,
      q.quote reports lists = .ok (.fee amount) ∧
        Zatoshis.ofNat? amount = some Q.balance.feePaid :=
  ⟨_, quote_eq_feePaid_final ha h, Zatoshis.ofNat?_of_le Q.balance.feePaid.le_max⟩

/-! ## The quote without a proposal -/

/-- The quote of a request whose output would have less than its least value.

Hypotheses: the assumptions hold, and the function returns the failure with the missing value
`missing`.

Conclusion: the second stage gives some selected inputs `s`. The value of the output with `s` is the
least value less `missing`. The quote is the mode fee of the candidate of `s`, in the change mode of
the use of its excess, and the amount that this use adds to the fee. -/
theorem quote_of_valueMissing (ha : q.Assumptions lists v) {missing : Nat}
    (h : q.outcome reports lists = .ok (.failure (some (.allFunds (.valueMissing missing))))) :
    ∃ s, q.GivenBy lists s .second ∧ q.valueOf lists s = q.leastValue - missing ∧
      q.quote reports lists = .ok (.fee
        ((q.residualContext s.exactNotes s.use.mode).modeFee (q.candidateOf lists s).counts +
          s.use.addedToFee)) := by
  have hstates := (outcome_eq_failure_iff ha _).mp h
  rw [outcome_eq_stepOutcome ha] at h
  cases hstates with
  | valueMissing hpasses hfirst hsecond hfits hkept =>
    have hnone : q.firstStage lists = .ok none := by
      rcases firstStage_cases ha with ⟨_, _, _, _, hnot⟩ | ⟨hstage, _⟩ | ⟨_, hnot⟩
      · exact absurd hfirst hnot
      · exact hstage
      · exact absurd hfirst hnot
    have hstage := hsecond.secondStage_eq_selected hfits hkept
    have hstep := (step_eq_secondStage ha hpasses hfirst).trans hstage
    rw [hstep] at h
    rcases stepOutcome_eq_failure (Except.ok.inj h) with hfailure | ⟨_, hs, hlt, hreason⟩
    · nomatch hfailure
    · cases hs
      have hmissing := AllFundsReason.valueMissing.inj (ClassReason.allFunds.inj hreason)
      refine ⟨_, ⟨hnone, hstage⟩, by omega, ?_⟩
      rw [quote_eq_stepQuote ha, hstep]
      rfl

/-- The quote of every other failure. Let the function return the failure with the reason `reason`,
which is not a missing value. Then the quote is the failure with the same reason. The theorem needs
no assumption. -/
theorem quote_of_failure {reason : ClassReason}
    (h : q.outcome reports lists = .ok (.failure (some reason)))
    (hreason : ∀ missing, reason ≠ .allFunds (.valueMissing missing)) :
    q.quote reports lists = .ok (.failure (some reason)) := by
  obtain ⟨_, hstep, hquote⟩ := exists_step_of_outcome_eq_ok h
  rcases stepOutcome_eq_failure hstep with rfl | ⟨_, _, _, hmissing⟩
  · exact hquote
  · exact absurd hmissing (hreason _)

/-- The quote of an error of the fee rule. Let the function end with the error `err` of the search.
Then the quote is the same error. The theorem needs no assumption. -/
theorem quote_of_error {err : SearchError} (h : q.outcome reports lists = .ok (.error err)) :
    q.quote reports lists = .ok (.error err) := by
  obtain ⟨_, hstep, hquote⟩ := exists_step_of_outcome_eq_ok h
  rw [stepOutcome_eq_error hstep] at hquote
  exact hquote

/-- The quote is an error of the request exactly when the outcome of the function is that error. The
theorem needs no assumption. -/
theorem quote_eq_requestError_iff (err : ClassRequestError) :
    q.quote reports lists = .error err ↔ q.outcome reports lists = .error err := by
  unfold quote outcome
  cases q.checkedStep reports lists with
  | error _ => exact Iff.intro (fun h => by cases h; rfl) fun h => by cases h; rfl
  | ok _ => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

end ClassRequest

end InputSelection
