import InputSelection.AllFundsGreatest
import InputSelection.FreeInputs
import InputSelection.FurtherSound

/-!
# The free inputs of an all-funds request

This module defines the step by which the wallet adds free inputs to the unswept proposal of an
all-funds request (`AllFundsRequest.withFreeInputs`). The procedure is the one of a payment
(`SearchContext.addInputsBy`), for the fixed context with the residual output. The test of a new
candidate is `AllFundsRequest.deliver?`: the wallet computes the residual again for each new
candidate, and tests the range, the limits with the bound of the request, and the least residual.
The value of a free input goes to the residual output. For a split, the wallet divides the whole new
residual among the change outputs. The request, and so the split, stay the same for the whole step.

The wallet looks for free inputs in a named value pool with a cap of at least 1 that is a source
value pool of the unswept proposal, or that holds the residual output or another payout. It looks
for free inputs among the outputs of a named transparent input class when the transaction of the
unswept proposal has a transparent input or a transparent output, such as a transparent payout. The
free inputs are the dust notes and the uneconomic outputs of the lists from storage, for all lock
classes of the policy together. They are behind the eligible inputs, which the selection reads.

The module holds these theorems:

* every value pool and every transparent input class in which the wallet looks for free inputs is a
  named input class (`AllFundsRequest.namedPool_of_searchesFreeNotes`,
  `AllFundsRequest.sourceClass_of_mem_freeOutputClasses`);
* the facts of the proposal with free inputs (`AllFundsRequest.IsFinal`,
  `AllFundsRequest.withFreeInputs_isFinal`): the inputs of the unswept proposal come first; the free
  inputs are distinct inputs of the view, of named input classes, worth more than 0 and at most the
  floors of their classes; the mode fee stays the same; and the residual is that of the unswept
  proposal plus the value of the free inputs;
* a candidate with the mode fee of an admissible candidate, with usable source value pools and with
  input totals of at least the same sum, fails the test only by the range, the limits or the bound
  of the request, and never by its value (`AllFundsRequest.deliver?_isSome_iff_of_modeFee_eq`);
* so the same holds for every new candidate of a step of the procedure
  (`AllFundsRequest.deliver?_isSome_iff_of_step`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The function -/

/-- The proposal with free inputs of an all-funds request. The argument `q` is the request of the
unswept proposal, which can have a split, `lists` is the lists from storage, and `U` is the unswept
proposal. The wallet makes the steps of the procedure (`SearchContext.addInputsBy`) in the fixed
context with the residual output, starting with `U`. It keeps a new candidate when
`AllFundsRequest.deliver?` returns a balance for it. The structure of the transaction does not
depend on the value of the residual output, so the wallet computes the classes and the mode fees at
the value 0 of that output. The mode fee of every new candidate is that of `U`
(`SearchContext.freeCount`). -/
def withFreeInputs (q : AllFundsRequest) (lists : SearchLists) (U : Proposal) : Proposal :=
  (q.contextWith 0).addInputsBy lists
    (fun notes outputs => q.deliver? (Candidate.ofNotes notes outputs))
    U.attempt U.notes U.changeMode U.balance

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView} {U : Proposal} {r : Nat}

/-! ## The classes among which the wallet looks for free inputs -/

/-- A value pool in which the wallet looks for free inputs is a named value pool.

Hypotheses: the request meets its preconditions; the attempt of the unswept proposal `U` has the
kind `general` and the source value pools of the candidate of `U`; the inputs of `U` are a selection
of eligible inputs of the view; and the wallet looks for free inputs in `x`, for this attempt and
the change mode of the request.

Conclusion: `x` is a named value pool. -/
theorem namedPool_of_searchesFreeNotes (hpre : q.MeetsPreconditions)
    (hkind : U.attempt.kind = .general) (hsources : U.attempt.sources = U.candidate.sources)
    (hselection : q.EligibleSelection v U.notes U.attempt.outputs) {x : Pool}
    (h : (q.contextWith 0).searchesFreeNotes U.attempt q.mode x = true) :
    q.namedPool x = true := by
  have husable : ∀ y, U.attempt.sources y = true → (q.contextWith 0).usable y = true := by
    intro y hy
    rw [hsources, Candidate.sources_eq_true_iff] at hy
    exact (Bool.and_eq_true_iff.mp
      ((q.notes_mem_classes_iff y).mp (hselection.mem_classes _ hy))).1
  have hrules : ((q.contextWith 0).attemptContext U.attempt).Guarantees := by
    show ((q.contextWith 0).ruleContext U.attempt.kind).Guarantees
    rw [hkind]
    exact hpre
  have hv3 : RuleV3 ((q.contextWith 0).attemptContext U.attempt)
      { counts := fun _ => 0, totals := fun _ => 0 } q.mode := by
    show RuleV3 ((q.contextWith 0).ruleContext U.attempt.kind) _ _
    rw [hkind]
    exact q.ruleV3 _ 0
  obtain ⟨hu, hp, _⟩ := ((q.contextWith 0).queried_eq_true_iff x).mp
    (SearchContext.queried_of_searchesFreeNotes hrules husable hv3 h)
  exact Bool.and_eq_true_iff.mpr ⟨hu, hp⟩

/-- A transparent input class among whose outputs the wallet looks for free inputs is a source class
of the request. -/
theorem sourceClass_of_mem_freeOutputClasses {a : Attempt} {t : TransparentClass}
    (h : t ∈ (q.contextWith 0).freeOutputClasses a q.mode) : q.params.sourceClasses t = true :=
  (Bool.and_eq_true_iff.mp ((SearchContext.mem_freeOutputClasses_iff ..).mp h)).2

/-! ## The facts of the proposal with free inputs -/

/-- The facts of the proposal with free inputs. The argument `q` is the request of the unswept
proposal, `lists` is the lists, `v` is the view, `U` is the unswept proposal, `Q` is the proposal,
and `r` is the residual of `U`. The proposal `Q` delivers the residual `r` plus the value of its
free inputs (`AllFundsRequest.ProposalDelivers`, `Proposal.freeValue`). The structure does not say
that the inputs of `U` are eligible, and claims no greatest residual. -/
structure IsFinal (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (U Q : Proposal)
    (r : Nat) : Prop extends q.ProposalDelivers Q (r + Q.freeValue U.attempt U.notes) where
  /-- The mode fee is that of the unswept proposal. -/
  modeFee_eq : q.modeFee Q.candidate.counts = q.modeFee U.candidate.counts
  /-- The source value pools of the attempt are those of the candidate. -/
  sources_eq : Q.attempt.sources = Q.candidate.sources
  /-- The lock classes of the attempt are all lock classes of the policy together. -/
  locks_eq : Q.attempt.locks = q.locks
  /-- The attempt has the kind `general`. -/
  kind_eq : Q.attempt.kind = .general
  /-- The notes of each value pool are those of the unswept proposal, followed by first dust notes
  of the list from storage, when the wallet looks for free inputs in the value pool. -/
  extendsNotes : Q.ExtendsNotes U.notes ((q.contextWith 0).freeNoteLists lists U.attempt q.mode)
  /-- The transparent inputs are those of the unswept proposal, followed by first uneconomic outputs
  of each class among whose outputs the wallet looks for free inputs. -/
  extendsOutputs : Q.ExtendsOutputs U.attempt.outputs
    ((q.contextWith 0).freeOutputClasses U.attempt q.mode)
    ((q.contextWith 0).uneconomicOutputsIn lists U.attempt)
  /-- No two notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (Q.notes x)
  /-- No two transparent inputs have the same outpoint. -/
  outpoints_nodup : (Q.attempt.outputs.map SpendableOutput.outpoint).Nodup
  /-- Each free note is of a named value pool, and is a dust note of the view in a lock class of the
  policy: it is worth more than 0 and at most the floor. -/
  mem_furtherNotes : ∀ x, ∀ note ∈ Q.furtherNotes U.notes x, q.namedPool x = true ∧
    ∃ c ∈ q.locks.classes, note ∈ (v x).dust c q.params.floor
  /-- Each free transparent input has a source class of the request, is an output of the view in a
  lock class of the policy, and is worth at most the floor of its class. Every output is worth more
  than 0. -/
  mem_furtherOutputs : ∀ o ∈ Q.furtherOutputs U.attempt, q.params.sourceClasses o.cls = true ∧
    o ∈ q.locks.classes.flatMap v.outputs ∧ o.value ≤ q.params.outputFloor o.cls

/-- The proposal with free inputs has its facts.

Hypotheses: the request meets its preconditions; the lists agree with the view for the lock classes
of the policy together; the unswept proposal `U` delivers the residual `r`; its attempt has the kind
`general`, all lock classes of the policy together, and the source value pools of the candidate; and
its inputs are a selection of eligible inputs of the view.

Conclusion: the facts of `AllFundsRequest.IsFinal` hold for `q.withFreeInputs lists U`. -/
theorem withFreeInputs_isFinal (hpre : q.MeetsPreconditions)
    (hagree : lists.AgreesFor v q.params [q.locks]) (hU : q.ProposalDelivers U r)
    (hkind : U.attempt.kind = .general) (hlocks : U.attempt.locks = q.locks)
    (hsources : U.attempt.sources = U.candidate.sources)
    (hselection : q.EligibleSelection v U.notes U.attempt.outputs) :
    q.IsFinal lists v U (q.withFreeInputs lists U) r := by
  have hk : (q.contextWith 0).FreeInputsFold lists
      (fun notes outputs => q.deliver? (Candidate.ofNotes notes outputs)) U.attempt U.notes
      U.changeMode U.balance ((q.contextWith 0).freeOutputClasses U.attempt U.changeMode)
      (q.withFreeInputs lists U) :=
    (q.contextWith 0).addInputsBy_fold lists _ U.attempt U.notes U.changeMode U.balance
  rw [hU.changeMode_eq] at hk
  generalize q.withFreeInputs lists U = Q at hk
  have hfee : q.modeFee Q.candidate.counts = q.modeFee U.candidate.counts := hk.modeFee_eq
  have hresidual : q.residualOf Q.candidate = (r + Q.freeValue U.attempt U.notes : Nat) := by
    have htotal := hk.extendsNotes.sumClasses_totals hk.extendsOutputs.outputs_prefix
    change _ = sumClasses U.candidate.totals + _ at htotal
    have hr := hU.admissible.residualOf_eq.1
    rw [residualOf_eq_sub] at hr ⊢
    rw [hfee, htotal]
    omega
  have hdelivers : q.ProposalDelivers Q (r + Q.freeValue U.attempt U.notes) := by
    rcases hk.unswept_or_tested with heq | ⟨_, _, htest⟩
    · have hcandidate : Q.candidate = U.candidate := by
        rw [heq]
        rfl
      have hbalance : Q.balance = U.balance := by rw [heq]
      rw [hcandidate, hU.admissible.residualOf_eq.1] at hresidual
      rw [← Int.ofNat_inj.mp hresidual]
      exact ⟨hk.changeMode_eq, by rw [hcandidate, hbalance]; exact hU.balance_eq,
        by rw [hcandidate]; exact hU.admissible⟩
    · obtain ⟨r', hadm, hcall⟩ := deliver?_eq_some_iff.mp htest
      rw [← Int.ofNat_inj.mp (hadm.residualOf_eq.1.symm.trans hresidual)]
      exact ⟨hk.changeMode_eq, hcall, hadm⟩
  have hL : U.attempt.locks ∈ [q.locks] := List.mem_singleton.mpr hlocks
  have hnamed : ∀ x, (q.contextWith 0).searchesFreeNotes U.attempt q.mode x = true →
      q.namedPool x = true := fun _ =>
    namedPool_of_searchesFreeNotes hpre hkind hsources hselection
  have hsub : ∀ t ∈ (q.contextWith 0).freeOutputClasses U.attempt q.mode,
      (lists.outputs U.attempt.locks t).Sublist (v.outputsFor U.attempt.locks t) := fun _ ht =>
    SearchContext.outputs_sublist_of_agreesWith hagree hL (sourceClass_of_mem_freeOutputClasses ht)
  exact
    { toProposalDelivers := hdelivers
      modeFee_eq := hfee
      sources_eq := by
        rcases hk.unswept_or_tested with heq | ⟨_, hattempt, _⟩
        · rw [heq]
          exact hsources
        · rw [hattempt]
          rfl
      locks_eq := by
        rcases hk.unswept_or_tested with heq | ⟨_, hattempt, _⟩
        · rw [heq]
          exact hlocks
        · rw [hattempt]
          exact hlocks
      kind_eq := by
        rcases hk.unswept_or_tested with heq | ⟨_, hattempt, _⟩
        · rw [heq]
          exact hkind
        · rw [hattempt]
          unfold Attempt.withSources
          dsimp only
          rw [hkind]
          exact ite_self _
      extendsNotes := hk.extendsNotes
      extendsOutputs := hk.extendsOutputs
      distinctPositions := fun x => by
        obtain ⟨j, hx⟩ := hk.extendsNotes x
        rw [hx]
        refine SearchContext.distinctPositions_append_take_freeNoteLists hagree rfl hL (hnamed x)
          (hselection.distinctPositions x) (fun note hnote => ?_) j
        obtain ⟨c, _, hc⟩ :=
          ((v x).mem_eligibleFor_iff ..).mp (hselection.mem_notes x note hnote).2
        exact ⟨c, hc⟩
      outpoints_nodup := by
        obtain ⟨j, hj⟩ := hk.extendsOutputs
        rw [hj]
        exact SearchContext.outpoints_nodup_append_uneconomicOutputs_of_sublist
          (SearchContext.freeOutputClasses_nodup ..) hsub hselection.outpoints_nodup
          (fun o ho => hlocks ▸ (hselection.mem_outputs o ho).2) j
      mem_furtherNotes := fun x note hnote => by
        obtain ⟨j, hx⟩ := hk.extendsNotes x
        rw [Proposal.furtherNotes_eq_of_append hx] at hnote
        have hmem := List.mem_of_mem_take hnote
        exact ⟨hnamed x (SearchContext.mem_freeNoteLists hmem).1,
          hlocks ▸ SearchContext.mem_dust_of_mem_freeNoteLists hagree rfl hL (hnamed x) hmem⟩
      mem_furtherOutputs := fun o ho => by
        obtain ⟨hclass, hmem⟩ :=
          SearchContext.mem_uneconomicOutputsIn_of_mem_furtherOutputs hk.extendsOutputs ho
        exact ⟨sourceClass_of_mem_freeOutputClasses hclass,
          hlocks ▸ SearchContext.mem_view_of_mem_uneconomicOutputsIn (hsub _ hclass).subset hmem,
          (SearchContext.mem_uneconomicOutputsIn_iff.mp hmem).2.2⟩ }

/-! ## The tests of a new candidate -/

/-- A candidate with the mode fee of an admissible candidate never fails by its value.

Hypotheses: the request meets its preconditions; every source value pool of `c'` is usable; `c` is
admissible at `r`; `c'` has the mode fee of `c`; and the input totals of `c'` sum to at least those
of `c`. The mode fee of `c` is at most `MAX_MONEY`, so the mode fee of `c'` is available.

Conclusion: the wallet has a balance for `c'` exactly when the input totals of `c'` sum to at most
`MAX_MONEY`, and the spend counts of `c'` are within the limits and the bound of the request. -/
theorem deliver?_isSome_iff_of_modeFee_eq {c c' : Candidate} (hpre : q.MeetsPreconditions)
    (husable : (q.rules 0).SourcesUsable c') (hc : q.AdmissibleAt c r)
    (hfee : q.modeFee c'.counts = q.modeFee c.counts)
    (htotal : sumClasses c.totals ≤ sumClasses c'.totals) :
    (q.deliver? c').isSome = true ↔
      sumClasses c'.totals ≤ MAX_MONEY ∧ q.withinLimits c'.counts = true := by
  rw [deliver?_isSome_iff hpre husable]
  have hle : (q.leastResidual : Int) ≤ q.residualOf c' := by
    obtain ⟨hr, hle⟩ := hc.residualOf_eq
    rw [residualOf_eq_sub] at hr ⊢
    omega
  exact ⟨fun h => ⟨h.1, h.2.1⟩, fun h => ⟨h.1, h.2, hle⟩⟩

/-- A new candidate of a step never fails by its value.

Hypotheses: the request meets its preconditions; the unswept proposal `U` is admissible at `r`; its
attempt has the kind `general` and the source value pools of its candidate; its inputs are a
selection of eligible inputs of the view; `Q` is a proposal in the procedure for `U`
(`SearchContext.FreeInputsFold`), for any test; the inputs `s` of the step have their class, and
their first ones extend the inputs of `U` (`SearchContext.TrialsExtend`), as in every step of the
procedure; and `j` is a count from 1 to the greatest number of further spends.

Conclusion: the wallet has a balance for the new candidate with the first `j` inputs of `s` exactly
when its input totals sum to at most `MAX_MONEY`, and its spend counts are within the limits and the
bound of the request. -/
theorem deliver?_isSome_iff_of_step (hpre : q.MeetsPreconditions)
    (hU : q.AdmissibleAt U.candidate r) (hkind : U.attempt.kind = .general)
    (hsources : U.attempt.sources = U.candidate.sources)
    (hselection : q.EligibleSelection v U.notes U.attempt.outputs) {test : CandidateTest}
    {classes classes' : List TransparentClass} {Q : Proposal}
    (hk : (q.contextWith 0).FreeInputsFold lists test U.attempt U.notes q.mode U.balance classes Q)
    {s : ClassInputs} (hs : s.OfClass)
    (htrial : (q.contextWith 0).TrialsExtend lists U.attempt U.notes q.mode classes' Q s) {j : Nat}
    (hj1 : 1 ≤ j) (hjk : j ≤ (q.contextWith 0).freeCount U.attempt q.mode
      (q.modeFee U.candidate.counts) Q.candidate.counts s.cls s.length) :
    let c := Candidate.ofNotes ((s.take j).addNotes Q.notes)
      ((s.take j).addOutputs Q.attempt.outputs)
    (q.deliver? c).isSome = true ↔
      sumClasses c.totals ≤ MAX_MONEY ∧ q.withinLimits c.counts = true := by
  obtain ⟨hjn, hfee⟩ := hk.toKeepsModeAndFee.modeFee_trial hs hj1 hjk
  let N := Proposal.withNotes U.attempt ((s.take j).addNotes Q.notes) q.mode U.balance
    ((s.take j).addOutputs Q.attempt.outputs)
  obtain ⟨hnotes, houtputs, _⟩ := htrial j hj1 hjn N rfl rfl
  have htotal := hnotes.sumClasses_totals houtputs.outputs_prefix
  refine deliver?_isSome_iff_of_modeFee_eq (c := U.candidate) (c' := N.candidate) hpre
    (fun x hx => ?_) hU hfee (htotal ▸ Nat.le_add_right _ _)
  obtain ⟨note, hnote⟩ := List.exists_mem_of_length_pos hx
  obtain ⟨i, hi⟩ := hnotes x
  change note ∈ N.notes x at hnote
  rw [hi] at hnote
  have hnamed : q.namedPool x = true := (List.mem_append.mp hnote).elim
    (fun h => (hselection.mem_notes x note h).1)
    fun h => namedPool_of_searchesFreeNotes hpre hkind hsources hselection
      (SearchContext.mem_freeNoteLists (List.mem_of_mem_take h)).1
  exact (Bool.and_eq_true_iff.mp hnamed).1

end AllFundsRequest

end InputSelection
