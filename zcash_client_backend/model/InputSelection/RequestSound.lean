import InputSelection.Request

/-!
# Soundness of the function for a request

This module holds the theorems about a result of the function for a request
(`SearchContext.runRequest`). The errors of the function for a request are in the module
`RequestErrors`.

* Soundness: for lists that agree with the view, a result comes from an attempt of the list, after
  the checks and the test of the range passed, and it is sound for that attempt
  (`SearchContext.ResultSound`), with a note in each source value pool
  (`SearchContext.runRequest_result_sound`).
* The evaluation of the candidate of a result passes in the change mode of the result, with its
  balance (`SearchContext.runRequest_result_candidateOutcome`).
* The facts of the closure states for a candidate and its transaction
  (`SearchContext.ClosureRuleFacts`): for every value pool, the rule of its closure state holds for
  the spends of the candidate and the outputs of the transaction; no value pool in the first stage
  of closure holds a payment; no value pool in the second stage of closure has an output; no value
  pool that is not active has a spend or an output; and every value pool in the first stage of
  closure satisfies its form of rule V2. Under the guarantees, these facts hold in three cases:
  * for a result, when the lists agree with the view
    (`SearchContext.runRequest_result_closureRules`);
  * for every call of the balance function that returns a balance for a candidate whose spend counts
    and input totals agree and whose source value pools are usable
    (`SearchContext.closureRuleFacts_of_balanceCall`);
  * for every sound proposal of an attempt of the list
    (`SearchContext.ProposalSound.closureRules`).
* No bundle in a value pool that is not usable, in the layout of a transaction. Under the
  guarantees, the layout has no such bundle in three cases:
  * for a result, when the lists agree with the view
    (`SearchContext.runRequest_result_noBundle_of_notUsable`), and so the layout has none in a value
    pool that is not active (`SearchContext.runRequest_result_noBundle_of_notActive`);
  * for every candidate with usable source value pools for which rule V3 holds, when the required
    bundles are usable (`SearchContext.noBundle_of_ruleV3`);
  * for every sound proposal of an attempt of the list, when the required bundles are usable
    (`SearchContext.ProposalSound.noBundle_of_notUsable`).
* For lists that agree with the view, the candidates of the search within an attempt of the list are
  selections of the eligible notes of the attempt with its source value pools
  (`SearchContext.selection_of_mem_attemptCandidates`). When the lists also pass the test of the
  range, the input totals of each candidate sum to at most `MAX_MONEY`
  (`SearchContext.sumClasses_le_of_mem_attemptCandidates`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-! ## Soundness -/

/-- Soundness of the function for a request.

Hypotheses: the lists agree with the view; the function for a request returns the value `r` of a
search; and the outcome of `r` is `.result a notes m b`.

Conclusion: the checks of the request pass; the lists pass the test of the range; `a` is an attempt
of the list; the result is sound for `a` (`SearchContext.ResultSound`): a selection of the eligible
notes of `a` holds `notes`, with the source value pools of `a`, in a listed change mode `m`, within
the limits, admissible in `m` in the rule context of `a`, with the balance `b` that conserves the
value; and `notes` holds a note in each source value pool of `a`. -/
theorem runRequest_result_sound {r : SearchRun} {a : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hagree : lists.AgreesWith v sc.params)
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m b) :
    sc.PassesChecks ∧ sc.passesRange lists = true ∧ a ∈ sc.attempts lists ∧
      sc.ResultSound v a notes m b ∧ ∀ y, a.sources y = true → notes y ≠ [] := by
  obtain ⟨hc, hpass, hs⟩ := (runRequest_eq_ok_iff ..).mp h
  rw [← hs] at hr
  obtain ⟨pre, post, hl, _, ho, _⟩ := search_result hr
  have ha : a ∈ sc.attempts lists := by rw [hl]; exact List.mem_append_cons_self
  exact ⟨hc, hpass, ha, attemptSearch_result_sound hagree ha ho⟩

/-- The facts of the closure states for a transaction. The argument `sc` is the fixed context, `a`
is the attempt, `c` is the candidate, `m` is the change mode, and `b` is the balance. The structure
holds five facts, for the change destination of `m` and the change that `b` returns:

* for every value pool `x`, the rule of the closure state of `x` holds for the spends of `c` in `x`,
  the inputs of `c` from outside `x`, and the outputs of the transaction in `x`: the payments in
  `x`, and the change outputs, worth the change of `b`, when the change goes to `x`;
* in every value pool in the first stage of closure, the request has no payment;
* in every value pool in the second stage of closure, the request has no payment and the change
  does not go there;
* in every value pool that is not active, `c` spends no note, the request has no payment, and the
  change does not go there;
* the forms of rule V2 hold, for the mode fee of `c` in `m` in the rule context of `a`. -/
structure ClosureRuleFacts (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode)
    (b : TransactionBalance) : Prop where
  /-- The rule of the closure state of every value pool holds. -/
  rules : ∀ x, (sc.closures x).Rule
    { spendCount := c.counts (.notes x)
      spendValue := c.totals (.notes x)
      outsideCount := sumClassesExcept c.counts (.notes x)
      outputCount := sc.payouts.outputCountIn m.destination x
      outputValue :=
        sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x }
  /-- No payment in a value pool in the first stage of closure. -/
  firstStage : ∀ x, sc.closures x = .firstStage → sc.payouts.paymentCount x = 0
  /-- No payment and no change in a value pool in the second stage of closure. -/
  secondStage : ∀ x, sc.closures x = .secondStage →
    sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x
  /-- No spend, no payment and no change in a value pool that is not active. -/
  notActive : ∀ x, sc.closures x = .notActive →
    c.counts (.notes x) = 0 ∧ sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x
  /-- The forms of rule V2 hold. -/
  forms : RuleV2Forms sc.closures c.counts c.totals sc.payouts m.destination
    ((sc.attemptContext a).modeFee m c.counts)

/-- The closure rules for a call that returns a balance. Let the fixed context have the guarantees,
let the spend counts and the input totals of the candidate `c` agree, and let every source value
pool of `c` be usable. If the call of the balance function for `c` in the change mode `m`, in the
rule context of the attempt `a`, returns `b`, then the facts of the closure states
`sc.ClosureRuleFacts a c m b` hold. -/
theorem closureRuleFacts_of_balanceCall {a : Attempt} {c : Candidate} {m : ChangeMode}
    {b : TransactionBalance} (hg : sc.Guarantees) (hcounts : c.CountsAgree)
    (husable : (sc.attemptContext a).SourcesUsable c) (hb : sc.balanceCall a c m = .ok b) :
    sc.ClosureRuleFacts a c m b := by
  have hrules := hg.rules a.kind
  have hadm := (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mp ⟨b, hb⟩
  exact
    { rules := ruleV2_of_balanceCall hb
      firstStage := fun x hx => hrules.noClosedPoolPayment x (Or.inl hx)
      secondStage := ruleV3_secondStage hrules.noClosedPoolPayment hrules.receiveChangeUsable
        hrules.listedCanReceiveChange hadm.v3
      notActive := ruleV3_notActive hrules.usableActive hrules.paymentsUsable
        hrules.receiveChangeUsable hrules.listedCanReceiveChange husable hadm.v3
      forms := (ruleV2_iff_forms_of_ruleV3 hrules hcounts husable hadm.v3 hadm.v0).mp hadm.v2 }

/-- The closure rules for a sound proposal. Let the fixed context have the guarantees, let `a` be an
attempt of the list, and let `sc.ProposalSound v a modes notes m b` hold. Then the facts of the
closure states `sc.ClosureRuleFacts a (Candidate.ofNotes notes a.outputs) m b` hold. -/
theorem ProposalSound.closureRules {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hs : sc.ProposalSound v a modes notes m b) :
    sc.ClosureRuleFacts a (Candidate.ofNotes notes a.outputs) m b := by
  have hcounts : (Candidate.ofNotes notes a.outputs).CountsAgree := by
    obtain ⟨s, hsel⟩ := hs.selection
    rw [← hsel]
    exact s.countsAgree_candidate
  exact closureRuleFacts_of_balanceCall hg hcounts (sourcesUsable_of_mem_attempts ha hs.sources)
    hs.balance

/-- No bundle in a value pool that is not usable, for a candidate with usable source value pools.
Let the fixed context have the guarantees, let every value pool whose bundle the padding of the
caller requires be usable, let every source value pool of the candidate `c` be usable, and let rule
V3 hold for `c` and `m` in the rule context of the attempt `a`. Then for every value pool `x` that
is not usable, the bundle of `x` in the layout `sc.layout.layout (sc.attemptContext a) m c.counts`
is `BundleLayout.empty`. -/
theorem noBundle_of_ruleV3 {a : Attempt} {c : Candidate} {m : ChangeMode} (hg : sc.Guarantees)
    (hreq : sc.RequiredBundlesUsable) (husable : (sc.attemptContext a).SourcesUsable c)
    (hv3 : RuleV3 (sc.attemptContext a) c m) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m c.counts).shielded x = BundleLayout.empty := by
  intro x hx
  have hnreq : (sc.layout.style x).requiresBundle (sc.layout.padding x) = false :=
    Bool.eq_false_iff.mpr fun ht => by
      rw [hreq x ht] at hx
      nomatch hx
  exact LayoutContext.layout_notUsable (hg.rules a.kind) husable hv3 hx hnreq

/-- No bundle in a value pool that is not usable, for a sound proposal. Let the fixed context have
the guarantees, let every value pool whose bundle the padding of the caller requires be usable, let
`a` be an attempt of the list, and let `sc.ProposalSound v a modes notes m b` hold. Then for every
value pool `x` that is not usable, the bundle of `x` in the layout
`sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes a.outputs).counts` is
`BundleLayout.empty`. -/
theorem ProposalSound.noBundle_of_notUsable {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hreq : sc.RequiredBundlesUsable) (ha : a ∈ sc.attempts lists)
    (hs : sc.ProposalSound v a modes notes m b) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts).shielded x =
        BundleLayout.empty :=
  noBundle_of_ruleV3 hg hreq (sourcesUsable_of_mem_attempts ha hs.sources) hs.admissible.v3

/-- The evaluation of the candidate of a result. If the function for a request returns the value `r`
of a search, and the outcome of `r` is `.result a notes m b`, then the evaluation of the candidate
`Candidate.ofNotes notes a.outputs` in the attempt `a`, with no record before it, passes in `m` with
the balance `b`. -/
theorem runRequest_result_candidateOutcome {r : SearchRun} {a : Attempt}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m b) :
    sc.candidateOutcome a notes = .passes m b := by
  obtain ⟨_, _, hs⟩ := (runRequest_eq_ok_iff ..).mp h
  rw [← hs] at hr
  obtain ⟨_, _, _, _, ho, _⟩ := search_result hr
  obtain ⟨_, _, _, _, hpass⟩ := (attemptSearch_outcome_eq_result_iff ..).mp ho
  exact hpass

/-- Soundness in the terms of the closure states.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `r` of a search; and the outcome of `r` is `.result a notes m b`.

Conclusion, for the candidate `Candidate.ofNotes notes a.outputs`, the change destination of `m` and
the change that the balance `b` returns:

* for every value pool `x`, the rule of the closure state of `x` holds for the spends of the
  candidate in `x`, its inputs from outside `x`, and the outputs of the transaction in `x`: the
  payments in `x`, and the change outputs, worth the change of `b`, when the change goes to `x`;
* in every value pool in the first stage of closure, the request has no payment;
* in every value pool in the second stage of closure, the request has no payment and the change does
  not go there;
* in every value pool that is not active, the candidate spends no note, the request has no payment,
  and the change does not go there;
* the forms of rule V2 hold, for the mode fee of the candidate in `m` in the rule context of `a`. -/
theorem runRequest_result_closureRules {r : SearchRun} {a : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) :
    (∀ x, (sc.closures x).Rule
      { spendCount := (Candidate.ofNotes notes a.outputs).counts (.notes x)
        spendValue := (Candidate.ofNotes notes a.outputs).totals (.notes x)
        outsideCount := sumClassesExcept (Candidate.ofNotes notes a.outputs).counts (.notes x)
        outputCount := sc.payouts.outputCountIn m.destination x
        outputValue :=
          sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x }) ∧
    (∀ x, sc.closures x = .firstStage → sc.payouts.paymentCount x = 0) ∧
    (∀ x, sc.closures x = .secondStage →
      sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x) ∧
    (∀ x, sc.closures x = .notActive →
      (Candidate.ofNotes notes a.outputs).counts (.notes x) = 0 ∧ sc.payouts.paymentCount x = 0 ∧
        changePool m.destination ≠ some x) ∧
    RuleV2Forms sc.closures (Candidate.ofNotes notes a.outputs).counts
      (Candidate.ofNotes notes a.outputs).totals sc.payouts m.destination
      ((sc.attemptContext a).modeFee m (Candidate.ofNotes notes a.outputs).counts) := by
  obtain ⟨_, _, ha, hsound, _⟩ := runRequest_result_sound hagree h hr
  have hf := ProposalSound.closureRules hg ha hsound
  exact ⟨hf.rules, hf.firstStage, hf.secondStage, hf.notActive, hf.forms⟩

/-- No bundle in a value pool that is not usable.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `r` of a search; and the outcome of `r` is `.result a notes m b`.

Conclusion: for every value pool `x` that is not usable, the bundle of `x` in the layout of the
result, `sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes a.outputs).counts`, is
`BundleLayout.empty`. The candidate spends no note of `x`, the transaction has no real output in
`x`, and the padding of the caller does not require the bundle of `x`, because the checks of the
request passed. -/
theorem runRequest_result_noBundle_of_notUsable {r : SearchRun} {a : Attempt}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts).shielded x =
        BundleLayout.empty := by
  obtain ⟨hc, _, ha, hsound, _⟩ := runRequest_result_sound hagree h hr
  exact ProposalSound.noBundle_of_notUsable hg hc.requiredBundlesUsable ha hsound

/-- No bundle in a value pool that is not active. Under the hypotheses of
`SearchContext.runRequest_result_noBundle_of_notUsable`, for every value pool `x` that is not
active, the bundle of `x` in the layout of the result is `BundleLayout.empty`. Under the guarantees
of the fixed context, every usable value pool is active, so a value pool that is not active is not
usable. -/
theorem runRequest_result_noBundle_of_notActive {r : SearchRun} {a : Attempt}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) :
    ∀ x, sc.closures x = .notActive →
      (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts).shielded x =
        BundleLayout.empty :=
  fun x hx => runRequest_result_noBundle_of_notUsable hg hagree h hr x
    (Bool.eq_false_iff.mpr fun hu => (hg.rules .general).usableActive x hu hx)

/-! ## The candidates of the search within an attempt -/

/-- For lists that agree with the view and an attempt `a` of the list, each candidate of the search
within `a` is the notes of a selection of the eligible notes of `a`, and has the source value pools
of `a`. -/
theorem selection_of_mem_attemptCandidates (hagree : lists.AgreesWith v sc.params) {a : Attempt}
    (ha : a ∈ sc.attempts lists) {notes : Pool → List Note}
    (hmem : notes ∈ sc.attemptCandidates lists a) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
      s.notes = notes ∧ (Candidate.ofNotes notes a.outputs).sources = a.sources := by
  rw [attemptCandidates] at hmem
  rcases sc.attemptSearch_cases lists a .empty with ⟨hmembers, _, hsteps⟩ | ⟨x, hsrc, _, hsteps⟩ |
    ⟨x, hlast, _, _, hsteps⟩
  · rw [hsteps] at hmem
    obtain ⟨l, hl, hn⟩ := AttemptStep.exists_of_mem_candidatesOf hmem
    obtain ⟨n, hn', hln⟩ := List.mem_map.mp hl
    rw [← Except.ok.inj hln, List.mem_singleton] at hn
    rw [hn]
    obtain ⟨⟨s, hs⟩, hsrc⟩ := selection_of_mem_candidatesWithoutNotes v sc.params.floor hmembers hn'
    exact ⟨s, hs, hsrc⟩
  · rw [hsteps, AttemptStep.candidatesOf, AttemptStep.candidatesOf, List.append_nil] at hmem
    obtain ⟨s, hs, _, _, hsrcs, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hmem
    exact ⟨s, hs, hsrcs⟩
  · rw [hsteps] at hmem
    obtain ⟨s, hs, _, hsrcs, _⟩ := selection_of_mem_severalSourceCandidates hagree ha hlast hmem
    exact ⟨s, hs, hsrcs⟩

/-- For lists that agree with the view and pass the test of the range, and an attempt `a` of the
list, the input totals of each candidate of the search within `a` sum to at most `MAX_MONEY`. -/
theorem sumClasses_le_of_mem_attemptCandidates (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {notes : Pool → List Note} (hmem : notes ∈ sc.attemptCandidates lists a) :
    sumClasses (Candidate.ofNotes notes a.outputs).totals ≤ MAX_MONEY := by
  obtain ⟨s, hs, _⟩ := selection_of_mem_attemptCandidates hagree ha hmem
  rw [← hs]
  exact Selection.sumClasses_totals_le_maxMoney (sc.totalValue_le_of_mem_attempts hagree hpass ha) s

end SearchContext

end InputSelection
