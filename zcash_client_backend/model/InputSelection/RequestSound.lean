import InputSelection.Request

/-!
# Soundness of the function for a request, and its errors

This module holds the theorems about a result and an error of the function for a request
(`SearchContext.runRequest`).

* Soundness: a result comes from an attempt of the list, after the checks and the test of the
  range passed, and it is sound for that attempt (`SearchContext.ResultSound`), with a note in each
  source value pool (`SearchContext.runRequest_result_sound`). The evaluation of the candidate of a
  result passes in the change mode of the result, with its balance
  (`SearchContext.runRequest_result_candidateOutcome`). Under the guarantees, for every value
  pool, the rule of its closure state holds for the spends of the candidate and the outputs of the
  transaction; no value pool in the second stage of closure has an output; no value pool that is not
  active has a spend or an output; and every value pool in the first stage of closure satisfies its
  form of rule V2 (`SearchContext.runRequest_result_closureRules`), as for every sound proposal
  (`SearchContext.ClosureRuleFacts`, `SearchContext.ProposalSound.closureRules`). Under the
  guarantees, the layout of a result has no bundle in a value pool that is not usable
  (`SearchContext.runRequest_result_noBundle_of_notUsable`), as for every sound proposal when the
  required bundles are usable
  (`SearchContext.ProposalSound.noBundle_of_notUsable`), and so none in a value pool that is not
  active (`SearchContext.runRequest_result_noBundle_of_notActive`).
* The candidates of the search within an attempt of the list are selections of the eligible notes
  of the attempt with its source value pools, and their input totals sum to at most `MAX_MONEY`
  when the lists pass the test of the range (`SearchContext.selection_of_mem_attemptCandidates`,
  `SearchContext.sumPools_le_of_mem_attemptCandidates`).
* An error: after the checks and the test of the range, the search over the attempts can end only
  with the error of the fee rule. The error comes from a call that the wallet made
  (`SearchContext.FeeErrorCall`): the evaluation of a candidate of the search within an attempt of
  the list, in a listed change mode within the limits, or a step of a search for a least count for a
  listed lower-bound mode in an attempt with two or more source value pools
  (`SearchContext.attemptSearch_error`, `SearchContext.runRequest_error`). Conversely, such a call
  ends the search within the attempt with that error
  (`SearchContext.FeeErrorCall.attemptSearch_outcome`, `SearchContext.feeErrorCall_iff`). The
  candidate of such a call has input totals within the range and a mode fee above it
  (`SearchContext.FeeErrorCall.exists_candidate`).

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
    sc.PassesChecks ∧ lists.passesRange sc.params = true ∧ a ∈ sc.attempts lists ∧
      sc.ResultSound v a notes m b ∧ ∀ y, a.sources y = true → notes y ≠ [] := by
  obtain ⟨hc, hpass, hs⟩ := (runRequest_eq_ok_iff ..).mp h
  rw [← hs] at hr
  obtain ⟨pre, post, hl, _, ho, _⟩ := search_result hr
  have ha : a ∈ sc.attempts lists := by rw [hl]; exact List.mem_append_cons_self
  exact ⟨hc, hpass, ha, attemptSearch_result_sound hagree ha ho⟩

/-- The facts of the closure states for a transaction. The argument `sc` is the fixed context, `a`
is the attempt, `c` is the candidate, `m` is the change mode, and `b` is the balance. The structure
holds four facts, for the change destination of `m` and the change that `b` returns:

* for every value pool `x`, the rule of the closure state of `x` holds for the spends of `c` in `x`
  and the outputs of the transaction in `x`: the payments in `x`, and the change outputs, worth the
  change of `b`, when the change goes to `x`;
* in every value pool in the second stage of closure, the request has no payment and the change
  does not go there;
* in every value pool that is not active, `c` spends no note, the request has no payment, and the
  change does not go there;
* the forms of rule V2 hold, for the mode fee of `c` in `m` in the rule context of `a`. -/
structure ClosureRuleFacts (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode)
    (b : TransactionBalance) : Prop where
  /-- The rule of the closure state of every value pool holds. -/
  rules : ∀ x, (sc.closures x).Rule
    { spendCount := c.counts x
      spendValue := c.totals x
      outputCount := sc.payouts.outputCountIn m.destination x
      outputValue :=
        sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x }
  /-- No payment and no change in a value pool in the second stage of closure. -/
  secondStage : ∀ x, sc.closures x = .secondStage →
    sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x
  /-- No spend, no payment and no change in a value pool that is not active. -/
  notActive : ∀ x, sc.closures x = .notActive →
    c.counts x = 0 ∧ sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x
  /-- The forms of rule V2 hold. -/
  forms : RuleV2Forms sc.closures c.totals sc.payouts m.destination
    ((sc.attemptContext a).modeFee m c.counts)

/-- The closure rules for a sound proposal. Let the fixed context have the guarantees, let `a` be an
attempt of the list, and let `sc.ProposalSound v a modes notes m b` hold. Then the facts of the
closure states `sc.ClosureRuleFacts a (Candidate.ofNotes notes) m b` hold. -/
theorem ProposalSound.closureRules {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hs : sc.ProposalSound v a modes notes m b) :
    sc.ClosureRuleFacts a (Candidate.ofNotes notes) m b := by
  have hrules := hg.rules a.kind
  have husable := sourcesUsable_of_mem_attempts ha hs.sources
  have hv3 := hs.admissible.v3
  have hcounts : (Candidate.ofNotes notes).CountsAgree := by
    obtain ⟨s, hsel⟩ := hs.selection
    rw [← hsel]
    exact s.countsAgree_candidate
  exact
    { rules := hs.ruleV2
      secondStage := ruleV3_secondStage hrules.noSecondStagePayment hrules.receiveChangeUsable
        hrules.listedCanReceiveChange hv3
      notActive := ruleV3_notActive hrules.usableActive hrules.paymentsUsable
        hrules.receiveChangeUsable hrules.listedCanReceiveChange husable hv3
      forms := (ruleV2_iff_forms_of_ruleV3 hrules hcounts husable hv3 hs.admissible.v0).mp
        hs.admissible.v2 }

/-- No bundle in a value pool that is not usable, for a sound proposal. Let the fixed context have
the guarantees, let every value pool whose bundle the padding of the caller requires be usable, let
`a` be an attempt of the list, and let `sc.ProposalSound v a modes notes m b` hold. Then for every
value pool `x` that is not usable, the bundle of `x` in the layout
`sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes).counts` is
`BundleLayout.empty`. -/
theorem ProposalSound.noBundle_of_notUsable {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hreq : sc.RequiredBundlesUsable) (ha : a ∈ sc.attempts lists)
    (hs : sc.ProposalSound v a modes notes m b) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes).counts).shielded x =
        BundleLayout.empty := by
  intro x hx
  have hnreq : (sc.layout.style x).requiresBundle (sc.layout.padding x) = false :=
    Bool.eq_false_iff.mpr fun ht => by
      rw [hreq x ht] at hx
      nomatch hx
  exact LayoutContext.layout_notUsable (hg.rules a.kind)
    (sourcesUsable_of_mem_attempts ha hs.sources) hs.admissible.v3 hx hnreq

/-- The evaluation of the candidate of a result. If the function for a request returns the value `r`
of a search, and the outcome of `r` is `.result a notes m b`, then the evaluation of the candidate
`Candidate.ofNotes notes` in the attempt `a`, with no record before it, passes in `m` with the
balance `b`. -/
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

Conclusion, for the candidate `Candidate.ofNotes notes`, the change destination of `m` and the
change that the balance `b` returns:

* for every value pool `x`, the rule of the closure state of `x` holds for the spends of the
  candidate in `x` and the outputs of the transaction in `x`: the payments in `x`, and the change
  outputs, worth the change of `b`, when the change goes to `x`;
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
      { spendCount := (Candidate.ofNotes notes).counts x
        spendValue := (Candidate.ofNotes notes).totals x
        outputCount := sc.payouts.outputCountIn m.destination x
        outputValue :=
          sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x }) ∧
    (∀ x, sc.closures x = .secondStage →
      sc.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x) ∧
    (∀ x, sc.closures x = .notActive →
      (Candidate.ofNotes notes).counts x = 0 ∧ sc.payouts.paymentCount x = 0 ∧
        changePool m.destination ≠ some x) ∧
    RuleV2Forms sc.closures (Candidate.ofNotes notes).totals sc.payouts m.destination
      ((sc.attemptContext a).modeFee m (Candidate.ofNotes notes).counts) := by
  obtain ⟨_, _, ha, hsound, _⟩ := runRequest_result_sound hagree h hr
  have hf := ProposalSound.closureRules hg ha hsound
  exact ⟨hf.rules, hf.secondStage, hf.notActive, hf.forms⟩

/-- No bundle in a value pool that is not usable.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `r` of a search; and the outcome of `r` is `.result a notes m b`.

Conclusion: for every value pool `x` that is not usable, the bundle of `x` in the layout of the
result, `sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes).counts`, is
`BundleLayout.empty`. The candidate spends no note of `x`, the transaction has no real output in
`x`, and the padding of the caller does not require the bundle of `x`, because the checks of the
request passed. -/
theorem runRequest_result_noBundle_of_notUsable {r : SearchRun} {a : Attempt}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes).counts).shielded x =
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
      (sc.layout.layout (sc.attemptContext a) m (Candidate.ofNotes notes).counts).shielded x =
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
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks),
      s.notes = notes ∧ (Candidate.ofNotes notes).sources = a.sources := by
  rw [attemptCandidates] at hmem
  rcases sc.attemptSearch_cases lists a none with ⟨_, _, hsteps⟩ | ⟨x, hsrc, _, hsteps⟩ |
    ⟨x, hlast, _, _, hsteps⟩
  · rw [hsteps] at hmem
    exact absurd hmem List.not_mem_nil
  · rw [hsteps, AttemptStep.candidatesOf, AttemptStep.candidatesOf, List.append_nil] at hmem
    obtain ⟨s, hs, _, _, hsrcs, _⟩ := selection_of_mem_oneSourceCandidates hagree ha hsrc hmem
    exact ⟨s, hs, hsrcs⟩
  · rw [hsteps] at hmem
    obtain ⟨s, hs, _, hsrcs, _⟩ := selection_of_mem_severalSourceCandidates hagree ha hlast hmem
    exact ⟨s, hs, hsrcs⟩

/-- For lists that agree with the view and pass the test of the range, and an attempt `a` of the
list, the input totals of each candidate of the search within `a` sum to at most `MAX_MONEY`. -/
theorem sumPools_le_of_mem_attemptCandidates (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {notes : Pool → List Note} (hmem : notes ∈ sc.attemptCandidates lists a) :
    sumPools (Candidate.ofNotes notes).totals ≤ MAX_MONEY := by
  obtain ⟨s, hs, _⟩ := selection_of_mem_attemptCandidates hagree ha hmem
  rw [← hs]
  exact Selection.sumPools_totals_le_maxMoney (sc.totalValue_le_of_mem_attempts hagree hpass ha) s

/-! ## The errors of the search -/

/-- The input totals of a member of a family of an attempt of the list sum to at most `MAX_MONEY`,
for lists that agree with the view and pass the test of the range, and a source value pool `x` of
the attempt as the last value pool of the family. -/
theorem sumPools_memberNotes_le_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {x : Pool} (hx : a.sources x = true) (n : SpendCounts) (o : FamilyOrder) (k : Nat) :
    sumPools (Candidate.ofNotes
      (lists.memberNotes sc.params a.sources a.locks n x o k)).totals ≤ MAX_MONEY := by
  cases o with
  | byAge => exact sumPools_ageMember_le_of_mem_attempts hagree hpass ha hx k
  | byValue => exact sumPools_valueMember_le_of_mem_attempts hagree hpass ha hx k

/-- A call of the wallet that returns the error of the fee rule, in the search within the attempt
`a`. The argument `sc` is the fixed context, `lists` is the note lists, and `a` is the attempt. The
proposition holds in two cases.

* An evaluation: the wallet evaluated the candidate of the notes `notes` in the search within `a`
  (`SearchContext.runEvaluated` of the candidates of the search). The wallet called the balance
  function for the change mode `m` in that evaluation (`SearchContext.calls`), which the change
  strategy lists for `a`; the candidate passes the limit test in `m`; and the call ends the search
  with `.feeUnavailable`.
* A step of a search for a least count. The attempt `a` has the last value pool `x` and an earlier
  value pool, so two or more source value pools. The pairs of `sc.familyPairs lists a x` are
  `ppre ++ (n, o) :: ppost`: for every pair of `ppre`, the searches for the least counts return
  results and no change mode passes for any member that the wallet evaluates for them. The listed
  lower-bound modes are `mpre ++ m :: mpost`, and the search for the least count of each change mode
  of `mpre` in the family of `(n, o)` returns no error. The counts at which the binary search
  without errors evaluates the predicate `LeastCount.okTrue` of the step in `m` are
  `kpre ++ k :: kpost`, and the step returns no error at the counts of `kpre`. The step of the
  wallet for the member with the count `k` in `m` returns `.error .feeUnavailable`.

In both cases the search within `a` ends with `.feeUnavailable`
(`SearchContext.FeeErrorCall.attemptSearch_outcome`). -/
inductive FeeErrorCall (sc : SearchContext) (lists : SearchLists) (a : Attempt) : Prop where
  /-- An evaluation of a candidate of the search within `a`. -/
  | evaluation {notes : Pool → List Note} {m : ChangeMode}
      (hmem : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a))
      (hcalled : m ∈ sc.calls a (Candidate.ofNotes notes))
      (hm : m ∈ sc.changeModes a.kind a.sources)
      (hlim : sc.PassesLimitTest a (Candidate.ofNotes notes) m)
      (hcall : sc.balanceCall a (Candidate.ofNotes notes) m = .ends .feeUnavailable)
  /-- A step of a search for the least count of a family of the search within `a`. -/
  | leastCountStep {x : Pool} {n : SpendCounts} {o : FamilyOrder} {m : ChangeMode} {k : Nat}
      {ppre ppost : List (SpendCounts × FamilyOrder)} {mpre mpost : List ChangeMode}
      {kpre kpost : List Nat} (hlast : a.lastPool? = some x) (hearlier : a.earlierPools ≠ [])
      (hpairs : sc.familyPairs lists a x = ppre ++ (n, o) :: ppost)
      (hppre : ∀ p ∈ ppre, ∃ results, sc.familyLeastCounts lists a p.1 x p.2 = .ok results ∧
        ∀ notes ∈ sc.familyCandidates lists a p.1 x p.2 results,
          sc.candidateOutcome a notes = .noChangeMode)
      (hmodes : sc.lowerBoundModes a = mpre ++ m :: mpost)
      (hmpre : ∀ m' ∈ mpre, (lists.familyLeastCountErr sc.params a.sources a.locks n x o sc.layout
        sc.feeRule (sc.attemptContext a) m').isOk = true)
      (hprobes : LeastCount.probes (fun j => LeastCount.okTrue
        ((Candidate.ofNotes (lists.memberNotes sc.params a.sources a.locks n x o j)).searchStep
          sc.layout sc.feeRule (sc.attemptContext a) m)) 1
        (lists.familyList sc.params a.locks x o).length = kpre ++ k :: kpost)
      (hkpre : ∀ j ∈ kpre, ((Candidate.ofNotes
        (lists.memberNotes sc.params a.sources a.locks n x o j)).searchStep sc.layout sc.feeRule
          (sc.attemptContext a) m).isOk = true)
      (hstep : (Candidate.ofNotes
        (lists.memberNotes sc.params a.sources a.locks n x o k)).searchStep sc.layout sc.feeRule
          (sc.attemptContext a) m = .error .feeUnavailable)

/-- An evaluation that ends the search within an attempt of the list. Let the lists agree with the
view and pass the test of the range, and let `a` be an attempt of the list. Let the candidates of
the search within `a` be `pre ++ notes :: post`, let no change mode pass for any candidate of `pre`,
and let the evaluation of the candidate of `notes` end with `e`. Then `e` is `.feeUnavailable`, and
the wallet made a call that returned it. -/
theorem feeErrorCall_of_evaluation (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {pre post : List (Pool → List Note)} {notes : Pool → List Note} {e : SearchError}
    (hl : sc.attemptCandidates lists a = pre ++ notes :: post)
    (hpre : ∀ n ∈ pre, sc.candidateOutcome a n = .noChangeMode)
    (herr : sc.candidateOutcome a notes = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  have hcand : notes ∈ sc.attemptCandidates lists a := by rw [hl]; exact List.mem_append_cons_self
  have hrun : notes ∈ sc.runEvaluated a (sc.attemptCandidates lists a) := by
    rw [hl, runEvaluated_append hpre, runEvaluated_cons_of_ne (fun h => nomatch herr.symm.trans h)]
    exact List.mem_append_right pre (List.mem_singleton.mpr rfl)
  obtain ⟨mpre, m, mpost, hmodes, _, hlim, hcall, hcalls, _⟩ := evaluate_error herr
  have hm : m ∈ sc.changeModes a.kind a.sources := by rw [hmodes]; exact List.mem_append_cons_self
  have hcalled : m ∈ sc.calls a (Candidate.ofNotes notes) := by
    rw [hcalls]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  obtain ⟨he, _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends
    (sumPools_le_of_mem_attemptCandidates hagree hpass ha hcand) hcall
  rw [he] at hcall
  exact ⟨he, .evaluation hrun hcalled hm hlim hcall⟩

/-- A search for a least count that ends the search within an attempt of the list. Let the lists
agree with the view and pass the test of the range, and let `a` be an attempt of the list with the
last value pool `x` and an earlier value pool. Let the pairs of `sc.familyPairs lists a x` be
`ppre ++ (n, o) :: ppost`, let the searches for the least counts of every pair of `ppre` return
results with no member for which a change mode passes, and let the searches for the least counts of
`(n, o)` return the error `e`. Then `e` is `.feeUnavailable`, and the wallet made a call that
returned it. -/
theorem feeErrorCall_of_familyLeastCounts (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {x : Pool} (hlast : a.lastPool? = some x) (hearlier : a.earlierPools ≠ []) {n : SpendCounts}
    {o : FamilyOrder} {ppre ppost : List (SpendCounts × FamilyOrder)}
    (hpairs : sc.familyPairs lists a x = ppre ++ (n, o) :: ppost)
    (hppre : ∀ p ∈ ppre, ∃ results, sc.familyLeastCounts lists a p.1 x p.2 = .ok results ∧
      ∀ notes ∈ sc.familyCandidates lists a p.1 x p.2 results,
        sc.candidateOutcome a notes = .noChangeMode)
    {e : SearchError} (herr : sc.familyLeastCounts lists a n x o = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  obtain ⟨_, _, _, hmodes, hmpre, _, _, k, _, hprobes, hkpre, hk⟩ :=
    exists_probe_of_familyLeastCounts_eq_error herr
  obtain ⟨he, _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends
    (sumPools_memberNotes_le_of_mem_attempts hagree hpass ha (Attempt.source_of_lastPool? hlast)
      n o k)
    ((Candidate.searchStep_eq_error_iff ..).mp hk)
  rw [he] at hk
  exact ⟨he, .leastCountStep hlast hearlier hpairs hppre hmodes hmpre hprobes hkpre hk⟩

/-- An error of the search within an attempt of the list.

Hypotheses: the lists agree with the view and pass the test of the range; `a` is an attempt of the
list; and the search within `a` ends with the error `e`, for some record before it.

Conclusion: `e` is `.feeUnavailable`, and the wallet made a call that returned it
(`SearchContext.FeeErrorCall`). The two errors of the range, `.inputTotalOutOfRange` and
`.poolTotalOutOfRange`, do not occur. -/
theorem attemptSearch_error (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    {record : Option DustRecord} {e : SearchError}
    (h : (sc.attemptSearch lists a record).outcome = .error e) :
    e = .feeUnavailable ∧ sc.FeeErrorCall lists a := by
  rcases sc.attemptSearch_cases lists a record with ⟨_, hs, _⟩ | ⟨x, _, _, hsteps⟩ |
    ⟨x, hlast, hearlier, hs, hsteps⟩
  · rw [hs] at h
    nomatch h
  · rcases (attemptSearch_outcome_eq_error_iff ..).mp h with
      ⟨pre, notes, post, hl, hpre, herr⟩ | ⟨_, hfe⟩
    · exact feeErrorCall_of_evaluation hagree hpass ha hl hpre herr
    · rw [hsteps] at hfe
      nomatch hfe
  · rw [hs] at h
    rcases severalSourceSearch_error_cases h with ⟨pre, notes, post, hl, hpre, herr⟩ |
      ⟨_, _, _, _, hsplit, hppre, herr, _⟩
    · have hcand : sc.attemptCandidates lists a = sc.severalSourceCandidates lists a x := by
        rw [attemptCandidates, hsteps]
        rfl
      exact feeErrorCall_of_evaluation hagree hpass ha (hcand.trans hl) hpre herr
    · exact feeErrorCall_of_familyLeastCounts hagree hpass ha hlast hearlier hsplit hppre herr

/-- The converse: a call that returns the error of the fee rule ends the search within the attempt.
If `sc.FeeErrorCall lists a` holds, then the search within `a` ends with `.feeUnavailable`, for
every record before it. The theorem has no other hypothesis. -/
theorem FeeErrorCall.attemptSearch_outcome {a : Attempt} (h : sc.FeeErrorCall lists a)
    (record : Option DustRecord) :
    (sc.attemptSearch lists a record).outcome = .error .feeUnavailable := by
  cases h with
  | evaluation hmem hcalled _ _ hcall =>
    have hrun := runCandidates_outcome_of_mem_runEvaluated hmem
      (evaluate_outcome_of_mem_calls hcalled hcall) record
    rw [attemptSearch_eq, AttemptRun.andThen_of_ne (fun h => nomatch hrun.symm.trans h), hrun]
  | @leastCountStep x n o m k ppre ppost mpre mpost kpre kpost hlast hearlier hpairs hppre hmodes
      hmpre hprobes hkpre hstep =>
    have herr : sc.familyLeastCounts lists a n x o = .error .feeUnavailable := by
      rw [familyLeastCounts, hmodes]
      refine ListExcept.mapM_append_cons_of_error ?_ hmpre mpost
      rw [SearchLists.familyLeastCountErr_eq]
      exact (LeastCount.leastErr_eq_error_iff ..).mpr ⟨kpre, k, kpost, hprobes, hkpre, hstep⟩
    have hs : sc.attemptSearch lists a record = sc.severalSourceSearch lists a x record := by
      rcases sc.attemptSearch_cases lists a record with ⟨hnil, _, _⟩ | ⟨y, hsrc, _, _⟩ |
        ⟨y, hlast', _, hs, _⟩
      · rw [Attempt.lastPool?, hnil] at hlast
        nomatch hlast
      · rw [Attempt.earlierPools, hsrc, PoolSet.members_single] at hearlier
        exact absurd rfl hearlier
      · rw [hlast] at hlast'
        rw [hs, ← Option.some.inj hlast']
    have hsplit : sc.severalSourceSteps lists a x =
        ppre.map (fun p => sc.familyStep lists a p.1 x p.2) ++
          sc.familyStep lists a n x o ::
            (ppost.map (fun p => sc.familyStep lists a p.1 x p.2) ++
              [sc.allNotesStep lists a]) := by
      rw [severalSourceSteps_eq_familyPairs, hpairs, List.map_append, List.map_cons,
        List.append_assoc, List.cons_append]
    have hpre : (AttemptRun.seq ((ppre.map (fun p => sc.familyStep lists a p.1 x p.2)).map
        (sc.runStep a)) record).outcome = .noResult := by
      rw [seq_map_runStep_outcome_eq_noResult_iff, runCandidates_outcome_eq_noResult_iff]
      refine ⟨fun notes hnotes => ?_, (AttemptStep.firstError?_eq_none_iff _).mpr fun s hs => ?_⟩
      · obtain ⟨l, hl, hn⟩ := AttemptStep.exists_of_mem_candidatesOf hnotes
        obtain ⟨p, hp, hpl⟩ := List.mem_map.mp hl
        obtain ⟨results, hres, hall⟩ := hppre p hp
        have hpl' : sc.familyStep lists a p.1 x p.2 = .ok l := hpl
        rw [familyStep_of_ok hres] at hpl'
        rw [← Except.ok.inj hpl'] at hn
        exact hall notes hn
      · obtain ⟨p, hp, hps⟩ := List.mem_map.mp hs
        obtain ⟨results, hres, _⟩ := hppre p hp
        have hps' : sc.familyStep lists a p.1 x p.2 = s := hps
        rw [← hps', familyStep_of_ok hres]
        exact ⟨_, rfl⟩
    obtain ⟨hval, _⟩ := severalSourceSearch_of_familyError hsplit herr hpre
    rw [hs, hval]
    rfl

/-- The calls that return the error of the fee rule are exactly the errors of the search within an
attempt of the list. Let the lists agree with the view and pass the test of the range, and let `a`
be an attempt of the list. Then `sc.FeeErrorCall lists a` holds exactly when the search within `a`
ends with `.feeUnavailable`. -/
theorem feeErrorCall_iff (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists) :
    sc.FeeErrorCall lists a ↔ sc.attemptOutcome lists a = .error .feeUnavailable := by
  refine ⟨fun h => h.attemptSearch_outcome none, fun h => ?_⟩
  obtain ⟨_, hcall⟩ := attemptSearch_error hagree hpass ha h
  exact hcall

/-- The candidate of a call that returns the error of the fee rule. Let the lists agree with the
view and pass the test of the range, and let `a` be an attempt of the list with
`sc.FeeErrorCall lists a`. Then some notes `notes` of a selection of the eligible notes of `a`, and
some change mode `m` that the change strategy lists for `a`, have input totals that sum to at most
`MAX_MONEY` and a mode fee in `m` above `MAX_MONEY`. -/
theorem FeeErrorCall.exists_candidate (hagree : lists.AgreesWith v sc.params)
    (hpass : lists.passesRange sc.params = true) {a : Attempt} (ha : a ∈ sc.attempts lists)
    (h : sc.FeeErrorCall lists a) :
    ∃ (notes : Pool → List Note) (m : ChangeMode),
      (∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks), s.notes = notes) ∧
      m ∈ sc.changeModes a.kind a.sources ∧
      sumPools (Candidate.ofNotes notes).totals ≤ MAX_MONEY ∧
      MAX_MONEY < sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes).counts := by
  cases h with
  | @evaluation notes m hmem _ hm _ hcall =>
    have hcand := mem_of_mem_runEvaluated hmem
    obtain ⟨s, hs, _⟩ := selection_of_mem_attemptCandidates hagree ha hcand
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp hcall
    exact ⟨notes, m, ⟨s, hs⟩, hm, sumPools_le_of_mem_attemptCandidates hagree hpass ha hcand, hgt⟩
  | @leastCountStep x n o m k _ _ mpre mpost _ _ hlast _ _ _ hmodes _ _ _ hstep =>
    have hx := Attempt.source_of_lastPool? hlast
    obtain ⟨s, hs⟩ := exists_selection_memberNotes hagree ha hx n o k
    have hm : m ∈ sc.lowerBoundModes a := by rw [hmodes]; exact List.mem_append_cons_self
    obtain ⟨hlisted, _⟩ := (mem_lowerBoundModes_iff ..).mp hm
    obtain ⟨_, _, hgt⟩ := (Candidate.balanceCall_eq_ends_feeUnavailable_iff ..).mp
      ((Candidate.searchStep_eq_error_iff ..).mp hstep)
    exact ⟨_, m, ⟨s, hs⟩, hlisted,
      sumPools_memberNotes_le_of_mem_attempts hagree hpass ha hx n o k, hgt⟩

/-- An error of the function for a request.

Hypotheses: the lists agree with the view; the function for a request returns the value `r` of a
search; and the outcome of `r` is `.error e`.

Conclusion: `e` is `.feeUnavailable`. The list of the attempts is `pre ++ a :: post`; the search
within every attempt of `pre` returns no result; the search within `a` ends with `.feeUnavailable`;
the wallet searches the attempts of `pre` and `a`, and no attempt after `a`; and the wallet made a
call in the search within `a` that returned the error (`SearchContext.FeeErrorCall`). -/
theorem runRequest_error {r : SearchRun} {e : SearchError}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (he : r.outcome = .error e) :
    e = .feeUnavailable ∧ ∃ pre a post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .error .feeUnavailable ∧ sc.searched lists = pre ++ [a] ∧
      sc.FeeErrorCall lists a := by
  obtain ⟨_, hpass, hs⟩ := (runRequest_eq_ok_iff ..).mp h
  rw [← hs] at he
  obtain ⟨pre, a, post, hl, hpre, ho, hsearched⟩ := search_error he
  have ha : a ∈ sc.attempts lists := by rw [hl]; exact List.mem_append_cons_self
  obtain ⟨hfee, hcall⟩ := attemptSearch_error hagree hpass ha ho
  rw [hfee] at ho
  exact ⟨hfee, pre, a, post, hl, hpre, ho, hsearched, hcall⟩

end SearchContext

end InputSelection
