import InputSelection.AllFundsAdmissible
import InputSelection.AllFundsProposal
import InputSelection.AllFundsRange

/-!
# The proposal with the greatest residual

This module holds the claim about the proposal of an all-funds request: it has the greatest residual
of all selections of eligible inputs of the view with at least one input with which the wallet can
answer the request. The module defines the facts of a proposal that answers the request
(`AllFundsRequest.IsAnswer`), and those of the proposal with the greatest residual
(`AllFundsRequest.IsGreatest`).

The hypotheses of the theorems on the proposal are:

* the preconditions of the request (`AllFundsRequest.MeetsPreconditions`);
* the lists agree with the view for the lock classes of the policy together, and pass the test of
  the range of the request (`AllFundsRequest.passesRange`);
* the size estimate does not fall as a layout grows and covers the spends and the transparent
  inputs, and the inputs of the source classes have a positive size.

They are the fields of `AllFundsRequest.Assumptions`. Under them, the module holds these theorems:

* a proposal of the function has the facts of `AllFundsRequest.IsGreatest`
  (`AllFundsRequest.greatestProposal_isGreatest`). The claim is about a run that ends without an
  error, and about selections with at least one input;
* when the function returns `none` for these lists, no selection of eligible inputs with at least
  one input is admissible (`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`);
* the only error of the function is that of the fee rule
  (`AllFundsRequest.eq_feeUnavailable_of_greatestProposal_eq_error`).

The residual of the kept choice is the greatest residual of all selections with at least one input
within the limits, also when it is less than the least residual or less than 0
(`AllFundsRequest.le_residual_of_select`). That theorem depends on neither the preconditions nor the
test of the range.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-! ## The residual of the kept choice -/

/-- The kept choice has the greatest residual of all selections with at least one input within the
limits.

Hypotheses: the lists agree with the view; the size estimate covers the spends and the transparent
inputs; the inputs of the source classes have a positive size; the selection ends without an error,
with the value `kept`; and `notes` and `outputs` are a selection of eligible inputs of the view,
with at least one input, within the limits of the request. The selection can hold inputs that are in
no list.

Conclusion: the wallet keeps a choice, and the residual of the selection is at most that of the kept
choice. -/
theorem le_residual_of_select (hagree : lists.AgreesFor v q.params [q.locks])
    (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    {kept : Option PricedChoice} (h : q.select lists = .ok kept) {notes : Pool → List Note}
    {outputs : List SpendableOutput} (hs : q.EligibleSelection v notes outputs)
    (hsome : ∃ k, 0 < (Candidate.ofNotes notes outputs).counts k)
    (hwithin : q.withinLimits (Candidate.ofNotes notes outputs).counts = true) :
    ∃ c, kept = some c ∧ q.residualOf (Candidate.ofNotes notes outputs) ≤ c.residual := by
  obtain ⟨hlen, hle⟩ := hs.residualOf_le hagree hvalid hcover hsize hwithin
  obtain ⟨c, hc, hgreatest⟩ := select_greatest h hsome hs.mem_classes hlen hwithin
  exact ⟨c, hc, Int.le_trans hle hgreatest⟩

/-! ## The inputs of a proposal in the view -/

/-- The first inputs of the lists are a selection of eligible inputs of the view, for lists that
agree with the view and a choice with inputs of named input classes alone. -/
theorem eligibleSelection_first (hagree : lists.AgreesFor v q.params [q.locks])
    {counts : SpendCounts} (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) :
    q.EligibleSelection v (q.firstNotes lists counts) (q.firstOutputs lists counts) := by
  have hnotes : ∀ x, 0 < counts (.notes x) → (q.firstNotes lists counts x).Sublist
      ((v x).orderWhere .mostValuableFirst q.locks fun note =>
        decide (q.params.floor < note.value)) := fun x hpos => by
    unfold firstNotes
    rw [eligibleByValue_eq hagree ((q.notes_mem_classes_iff x).mp (hclasses _ hpos))]
    exact (List.take_sublist _ _).trans (List.take_sublist _ _)
  have hempty : ∀ x, ¬ 0 < counts (.notes x) → q.firstNotes lists counts x = [] := fun x h => by
    unfold firstNotes
    rw [Nat.eq_zero_of_not_pos h, List.take_zero]
  have houtputs : ∀ t, q.params.sourceClasses t = true →
      ((q.contextWith 0).eligibleOutputsIn lists q.locks t).Sublist (v.outputsFor q.locks t) :=
    fun t ht => by
      rw [eligibleOutputsIn_eq hagree ht]
      exact (List.take_sublist _ _).trans List.filter_sublist
  have hsource : ∀ t ∈ (q.contextWith 0).orderedClasses q.params.sourceClasses,
      q.params.sourceClasses t = true := fun t =>
    ((q.contextWith 0).mem_orderedClasses_iff _ t).mp
  refine ⟨fun x => ?_, fun x note hnote => ?_, ?_, fun o ho => ?_⟩
  · by_cases hpos : 0 < counts (.notes x)
    · exact Note.DistinctPositions.sublist (hnotes x hpos)
        (((v x).distinctPositions_notesWhere q.locks _).perm ((v x).orderWhere_perm ..).symm)
    · rw [hempty x hpos]
      exact List.nodup_nil
  · by_cases hpos : 0 < counts (.notes x)
    · exact ⟨(q.notes_mem_classes_iff x).mp (hclasses _ hpos),
        ((v x).orderWhere_perm ..).mem_iff.mp ((hnotes x hpos).subset hnote)⟩
    · rw [hempty x hpos] at hnote
      exact absurd hnote List.not_mem_nil
  · exact WalletView.outpoints_nodup_flatMap ((q.contextWith 0).orderedClasses_nodup _) fun t ht =>
      (List.take_sublist _ _).trans (houtputs t (hsource t ht))
  · obtain ⟨t, ht, ho⟩ := List.mem_flatMap.mp ho
    have ho := List.mem_of_mem_take ho
    obtain ⟨_, hcls, hvalue⟩ := SearchContext.mem_eligibleOutputsIn_iff.mp ho
    rw [hcls]
    exact ⟨hsource t ht, (List.mem_filter.mp ((v.outputsFor_perm q.locks t).mem_iff.mp
      ((houtputs t (hsource t ht)).subset ho))).1, hvalue⟩

/-! ## The proposal -/

/-- The hypotheses of the theorems on the proposal of a request. The argument `q` is the request,
`lists` is the lists, and `v` is the view. -/
structure Assumptions (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) : Prop where
  /-- The request meets its preconditions. The wallet checks these facts before the selection. -/
  preconditions : q.MeetsPreconditions
  /-- The lists agree with the view for the lock classes of the policy together. Storage answers the
  queries of the wallet from this view. -/
  agrees : lists.AgreesFor v q.params [q.locks]
  /-- The lists pass the test of the range of the request. The wallet makes this test before the
  selection (`AllFundsRequest.passesRange`). -/
  passesRange : q.passesRange lists = true
  /-- The size estimate does not fall as a layout grows, and covers the spends. The wallet uses an
  estimate with these properties. -/
  validEstimate : q.context.layout.ValidEstimate
  /-- The size estimate covers the transparent inputs. The wallet counts the bytes of every
  transparent input in its estimate. -/
  coversTransparentInputs : q.context.layout.EstimateCoversTransparentInputs
  /-- The inputs of each source class have a positive size. The wallet knows the size of an input of
  each source class before the call. -/
  classSize_pos : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t

/-- The facts of a proposal that answers a request, whatever the choice of its inputs. The argument
`q` is the request, `lists` is the lists, `v` is the view, `P` is the proposal, and `r` is its
residual. -/
structure IsAnswer (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (P : Proposal)
    (r : Nat) : Prop where
  /-- The residual of the candidate of the proposal is `r`. -/
  residual : q.residualOf P.candidate = r
  /-- The source value pools of the attempt of the proposal are those of its candidate. -/
  sources_eq : P.attempt.sources = P.candidate.sources
  /-- The lock classes of the attempt are all lock classes of the policy together. -/
  locks_eq : P.attempt.locks = q.locks
  /-- The attempt of the proposal has the kind `general`. -/
  kind_eq : P.attempt.kind = .general
  /-- The notes of the proposal are the first eligible notes of the list of each value pool, as many
  as its candidate has. -/
  notes_eq : P.notes = q.firstNotes lists P.candidate.counts
  /-- The transparent inputs of the proposal are the first eligible outputs of the list of each
  source class, as many as its candidate has. -/
  outputs_eq : P.attempt.outputs = q.firstOutputs lists P.candidate.counts
  /-- The inputs of the proposal are a selection of eligible inputs of the view: distinct, in named
  input classes and in lock classes of the policy. -/
  selection : q.EligibleSelection v P.notes P.attempt.outputs
  /-- The proposal has at least one input. -/
  exists_input : ∃ k, 0 < P.candidate.counts k
  /-- The change mode is that of the request. -/
  changeMode_eq : P.changeMode = q.mode
  /-- The balance is that of the balance call with the residual output at `r`. -/
  balance_eq : P.candidate.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode =
    .ok P.balance
  /-- The candidate of the proposal is admissible at `r`. So the change values are those of the
  residual output, and the transaction pays exactly the mode fee. -/
  admissible : q.AdmissibleAt P.candidate r

/-- The facts of a proposal with the greatest residual. The argument `q` is the request, `lists` is
the lists, `v` is the view, `P` is the proposal, and `r` is its residual. -/
structure IsGreatest (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (P : Proposal)
    (r : Nat) : Prop extends q.IsAnswer lists v P r where
  /-- Every selection of eligible inputs of the view with at least one input that is admissible at
  some `r'` has `r' ≤ r`. -/
  greatest : ∀ notes outputs, q.EligibleSelection v notes outputs →
    (∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) →
      ∀ r', q.AdmissibleAt (Candidate.ofNotes notes outputs) r' → r' ≤ r
  /-- The proposal is that of the first taken choice with the greatest residual: the residual of
  every choice that the wallet takes before is less than `r`, and that of no taken choice is
  greater. -/
  first : ∃ pre post, q.takenChoices lists = pre ++ P.candidate.counts :: post ∧
    (∀ counts ∈ pre, q.residualOf (q.candidateOf lists counts) < r) ∧
    ∀ counts ∈ q.takenChoices lists, q.residualOf (q.candidateOf lists counts) ≤ r

/-- Every source value pool of the candidate of a choice with inputs of named input classes alone is
usable. -/
theorem sourcesUsable_of_mem_classes {c : Candidate} (h : ∀ k, 0 < c.counts k → k ∈ q.classes) :
    (q.rules 0).SourcesUsable c := fun x hx =>
  (Bool.and_eq_true_iff.mp ((q.notes_mem_classes_iff x).mp (h _ hx))).1

/-- The proposal from a priced choice.

Hypotheses: the request meets its preconditions; the price of `counts` is the priced choice `c`;
`counts` is within the limits of the request and has inputs of named input classes alone; and the
residual of `c` is at least the least residual of the request.

Conclusion: the function `AllFundsRequest.finish` returns the proposal of `c`, with a balance `b`
that the balance call returns, and the candidate of `c` is admissible at its residual. -/
theorem exists_finish_eq_of_price (hpre : q.MeetsPreconditions) {counts : SpendCounts}
    {c : PricedChoice} (hprice : q.price lists counts = .ok c)
    (hwithin : q.withinLimits counts = true) (hclasses : ∀ k, 0 < counts k → k ∈ q.classes)
    (hle : (q.leastResidual : Int) ≤ c.residual) :
    ∃ b, q.finish lists c = .ok (some (q.proposalOf lists c.counts b)) ∧
      (q.candidateOf lists c.counts).balanceCall q.context.layout q.context.feeRule
        (q.rules c.residual.toNat) q.mode = .ok b ∧
      q.AdmissibleAt (q.candidateOf lists c.counts) c.residual.toNat := by
  obtain ⟨rfl, _, hrange, hresidual⟩ := (price_eq_ok_iff counts c).mp hprice
  have hadm := (admissibleAt_iff hpre (c := q.candidateOf lists c.counts)
    (sourcesUsable_of_mem_classes hclasses) hrange c.residual.toNat).mpr
      ⟨hwithin, by omega, by omega⟩
  obtain ⟨b, hb, _⟩ := hadm.delivers
  exact ⟨b, by rw [finish, ite_eq_left hle, hb], hb, hadm⟩

/-- A proposal from a priced choice answers the request.

Hypotheses: the request meets its preconditions; the lists agree with the view; the price of
`counts` is the priced choice `c`; `counts` is within the limits of the request, has at least one
input, has inputs of named input classes alone, and has at most as many inputs of each class as its
list; and the function `AllFundsRequest.finish` returns the proposal `P` for `c`.

Conclusion: the residual `c.residual` is a natural number, `P` has the facts of
`AllFundsRequest.IsAnswer` for it, and the candidate of `P` has the spend counts `counts`. -/
theorem isAnswer_of_finish (hpre : q.MeetsPreconditions)
    (hagree : lists.AgreesFor v q.params [q.locks]) {counts : SpendCounts} {c : PricedChoice}
    (hprice : q.price lists counts = .ok c) (hwithin : q.withinLimits counts = true)
    (hsome : ∃ k, 0 < counts k) (hclasses : ∀ k, 0 < counts k → k ∈ q.classes)
    (hlen : ∀ k, counts k ≤ q.lengths lists k) {P : Proposal}
    (h : q.finish lists c = .ok (some P)) :
    (c.residual.toNat : Int) = c.residual ∧ q.IsAnswer lists v P c.residual.toNat ∧
      P.candidate.counts = counts := by
  by_cases hle : (q.leastResidual : Int) ≤ c.residual
  · obtain ⟨b, hfinish, hb, hadm⟩ := exists_finish_eq_of_price hpre hprice hwithin hclasses hle
    obtain ⟨rfl, _, _, hresidual⟩ := (price_eq_ok_iff counts c).mp hprice
    rw [hfinish] at h
    cases h
    have hcandidate := candidate_proposalOf hclasses hlen b
    have hnat : (c.residual.toNat : Int) = c.residual := Int.toNat_of_nonneg (by omega)
    refine ⟨hnat, ?_, by rw [hcandidate]; rfl⟩
    exact
      { residual := by rw [hcandidate, hnat, hresidual]
        sources_eq := by rw [hcandidate]; rfl
        locks_eq := rfl
        kind_eq := rfl
        notes_eq := by rw [hcandidate]; rfl
        outputs_eq := by rw [hcandidate]; rfl
        selection := eligibleSelection_first hagree hclasses
        exists_input := by rw [hcandidate]; exact hsome
        changeMode_eq := rfl
        balance_eq := by rw [hcandidate]; exact hb
        admissible := by rw [hcandidate]; exact hadm }
  · rw [finish, ite_eq_right hle] at h
    nomatch h

/-- The facts of a kept choice that the theorems on its proposal use. Let the wallet keep the choice
`c`. Then the price of its counts is `c`. The counts are within the limits of the request, have at
least one input, have inputs of named input classes alone, and have at most as many inputs of each
class as its list. -/
theorem price_of_select_eq_some {c : PricedChoice} (h : q.select lists = .ok (some c)) :
    q.price lists c.counts = .ok c ∧ q.withinLimits c.counts = true ∧ (∃ k, 0 < c.counts k) ∧
      (∀ k, 0 < c.counts k → k ∈ q.classes) ∧ ∀ k, c.counts k ≤ q.lengths lists k := by
  obtain ⟨pre, post, hsplit, hresidual, hfee, hrange, _⟩ := select_eq_some h
  exact ⟨(price_eq_ok_iff c.counts c).mpr ⟨rfl, hfee, hrange, hresidual⟩, of_mem_takenChoices
    (hsplit ▸ List.mem_append_right pre List.mem_cons_self : c.counts ∈ q.takenChoices lists)⟩

/-- The proposal from the kept choice. Under the preconditions of the request, let the wallet keep
the choice `c`, with a residual of at least the least residual of the request. Then the function
returns the proposal of `c`, with a balance `b` that the balance call returns, and the candidate of
`c` is admissible at its residual. -/
theorem exists_finish_eq (hpre : q.MeetsPreconditions) {c : PricedChoice}
    (h : q.select lists = .ok (some c)) (hle : (q.leastResidual : Int) ≤ c.residual) :
    ∃ b, q.finish lists c = .ok (some (q.proposalOf lists c.counts b)) ∧
      (q.candidateOf lists c.counts).balanceCall q.context.layout q.context.feeRule
        (q.rules c.residual.toNat) q.mode = .ok b ∧
      q.AdmissibleAt (q.candidateOf lists c.counts) c.residual.toNat :=
  have hkept := price_of_select_eq_some h
  exists_finish_eq_of_price hpre hkept.1 hkept.2.1 hkept.2.2.2.1 hle

/-- The proposal has the greatest residual of all selections with at least one input.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; and the function returns the proposal `P`.

Conclusion: `P` has the facts of `AllFundsRequest.IsGreatest` for some residual `r`. -/
theorem greatestProposal_isGreatest (ha : q.Assumptions lists v) {P : Proposal}
    (h : q.greatestProposal lists = .ok (some P)) : ∃ r, q.IsGreatest lists v P r := by
  unfold greatestProposal at h
  split at h
  next => nomatch h
  next => nomatch h
  next c hselect =>
    obtain ⟨hprice, hwithin, hsome, hclasses, hlen⟩ := price_of_select_eq_some hselect
    obtain ⟨hnat, hanswer, hcounts⟩ := isAnswer_of_finish ha.preconditions ha.agrees hprice hwithin
      hsome hclasses hlen h
    obtain ⟨pre, post, hsplit, _, _, _, hgreatest, hfirst⟩ := select_eq_some hselect
    exact ⟨c.residual.toNat,
      { toIsAnswer := hanswer
        greatest := fun notes outputs hs hinput r' hadm' => by
          obtain ⟨hr', _⟩ := hadm'.residualOf_eq
          obtain ⟨_, hc, hbound⟩ := le_residual_of_select ha.agrees ha.validEstimate
            ha.coversTransparentInputs ha.classSize_pos hselect hs hinput hadm'.withinLimits
          cases hc
          omega
        first := by
          rw [hcounts, hnat]
          exact ⟨pre, post, hsplit, hfirst, hgreatest⟩ }⟩

/-- When the function returns `none`, no selection with at least one input is admissible.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; the function returns `none`; and `notes` and `outputs` are a selection of eligible
inputs of the view with at least one input.

Conclusion: the selection is not admissible at any residual. The theorem is not about a call that
returns an error: then the wallet has no proposal, and some selection can be admissible. -/
theorem not_admissibleAt_of_greatestProposal_eq_none (ha : q.Assumptions lists v)
    (h : q.greatestProposal lists = .ok none) {notes : Pool → List Note}
    {outputs : List SpendableOutput} (hs : q.EligibleSelection v notes outputs)
    (hsome : ∃ k, 0 < (Candidate.ofNotes notes outputs).counts k) (r : Nat) :
    ¬ q.AdmissibleAt (Candidate.ofNotes notes outputs) r := by
  intro hadm
  obtain ⟨hr, hle⟩ := hadm.residualOf_eq
  have hkept := fun kept (hselect : q.select lists = .ok kept) => le_residual_of_select ha.agrees
    ha.validEstimate ha.coversTransparentInputs ha.classSize_pos hselect hs hsome hadm.withinLimits
  unfold greatestProposal at h
  split at h
  next => nomatch h
  next hselect =>
    obtain ⟨_, hc, _⟩ := hkept _ hselect
    nomatch hc
  next c hselect =>
    obtain ⟨_, hc, hbound⟩ := hkept _ hselect
    cases hc
    obtain ⟨b, hfinish, _⟩ := exists_finish_eq ha.preconditions hselect (by omega)
    rw [hfinish] at h
    nomatch h

/-- The error of the function is that of the fee rule.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request; and the function returns the error `e`.

Conclusion: `e` is the error of the fee rule, and the mode fee of some taken choice exceeds
`MAX_MONEY`. -/
theorem eq_feeUnavailable_of_greatestProposal_eq_error (ha : q.Assumptions lists v)
    {e : SearchError} (h : q.greatestProposal lists = .error e) :
    e = .feeUnavailable ∧ ∃ counts ∈ q.takenChoices lists, MAX_MONEY < q.modeFee counts := by
  unfold greatestProposal at h
  split at h
  next e' hselect =>
    cases h
    unfold select at hselect
    cases hmap : (q.takenChoices lists).mapM (q.price lists) with
    | ok priced =>
      rw [hmap] at hselect
      nomatch hselect
    | error e'' =>
      rw [hmap] at hselect
      cases hselect
      obtain ⟨pre, counts, post, hsplit, _, hprice⟩ := ListExcept.exists_of_mapM_eq_error hmap
      have hmem : counts ∈ q.takenChoices lists :=
        hsplit ▸ List.mem_append_right pre List.mem_cons_self
      cases price_eq_error hprice with
      | inl hfee => exact ⟨hfee.1, counts, hmem, hfee.2⟩
      | inr hrange =>
        exact absurd hrange.2 (Nat.not_lt_of_le (sumClasses_candidateOf_le_maxMoney ha.agrees
          ha.passesRange (of_mem_takenChoices hmem).2.2.1))
  next => nomatch h
  next c hselect =>
    by_cases hle : (q.leastResidual : Int) ≤ c.residual
    · obtain ⟨b, hfinish, _⟩ := exists_finish_eq ha.preconditions hselect hle
      rw [hfinish] at h
      nomatch h
    · rw [finish, ite_eq_right hle] at h
      nomatch h

end AllFundsRequest

end InputSelection
