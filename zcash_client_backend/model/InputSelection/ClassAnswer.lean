import InputSelection.ClassOutcomes
import InputSelection.ClassRules

/-!
# What holds for the first proposal of a request by class

This module defines the facts of the first proposal of a request by class
(`ClassRequest.IsAnswer`), for the stage that gives it (`ClassStage`) and its selected inputs. The
facts are those of selected inputs (`ClassRequest.IsSelection`), and these:

* the stage gives the selected inputs (`ClassRequest.GivenBy`). The notes of each exact class are
  the fewest first notes, worth at least its amount, of the list by age for the first stage, and of
  the list by value for the second;
* the number of inputs of each class with `everything` is its number of eligible inputs. For the
  first stage, the same holds for every class with "all";
* the output of the request has at least its least value;
* the proposal is that of the selected inputs (`ClassRequest.proposal?`). Its inputs are distinct
  eligible inputs of the view, and there is at least one.

Under the assumptions of `ClassRequest.Assumptions`, every proposal of the function
`ClassRequest.outcome` has these facts for some stage and some selected inputs
(`ClassRequest.exists_isAnswer`). The module `ClassAnswerFacts` has the theorems that follow from
the facts.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The stage of the function for a request by class that gives the selected inputs. -/
inductive ClassStage where
  /-- The first stage, with the notes of the exact classes by age. -/
  | first
  /-- The second stage, with the notes of the exact classes by value. -/
  | second
  deriving DecidableEq, Repr

namespace ClassRequest

/-- The lists of notes from which a stage takes the notes of the exact classes. The argument `q` is
the request, and `lists` is the lists. The result is the lists by age for the first stage, and the
lists by value for the second. -/
def exactLists (q : ClassRequest) (lists : SearchLists) : ClassStage → Pool → List Note
  | .first => lists.eligibleByAge q.locks
  | .second => lists.eligibleByValue q.params q.locks

/-- A stage gives selected inputs. The argument `q` is the request, `lists` is the lists, and `s` is
the selected inputs. For the second stage, the first stage has no selected inputs and no error. -/
def GivenBy (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : ClassStage → Prop
  | .first => q.firstStage lists = .ok (some s)
  | .second => q.firstStage lists = .ok none ∧ q.secondStage lists = .selected s

/-- Whether a stage gives selected inputs is decidable. -/
instance (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) :
    (stage : ClassStage) → Decidable (q.GivenBy lists s stage)
  | .first => inferInstanceAs (Decidable (q.firstStage lists = .ok (some s)))
  | .second =>
    inferInstanceAs (Decidable (q.firstStage lists = .ok none ∧ q.secondStage lists = .selected s))

/-- The facts of the first proposal of a request by class. The argument `q` is the request, `lists`
is the lists, `v` is the view, `stage` is the stage, `s` is the selected inputs, and `P` is the
proposal. -/
structure IsAnswer (q : ClassRequest) (lists : SearchLists) (v : WalletView) (stage : ClassStage)
    (s : SelectedInputs) (P : Proposal) : Prop extends q.IsSelection lists s where
  /-- The stage gives the selected inputs. -/
  givenBy : q.GivenBy lists s stage
  /-- The notes of each exact class are the fewest first notes of its list that are worth its
  amount. The list is that of the stage. -/
  notes_eq : q.exactNotes? (q.exactLists lists stage) = some s.exactNotes
  /-- Of each class with `everything`, the number of inputs is the number of eligible inputs. -/
  counts_everything : ∀ k ∈ q.everythingPart.classes,
    s.counts k = q.everythingPart.eligibleCounts lists k
  /-- For the first stage, the number of inputs of each class with "all" is its number of eligible
  inputs. -/
  counts_first : stage = .first → s.counts = q.allPart.eligibleCounts lists
  /-- The output of the request has at least its least value. -/
  leastValue_le : (q.leastValue : Int) ≤ q.valueOf lists s
  /-- The proposal is that of the selected inputs. -/
  proposal_eq : q.proposal? lists s = some P
  /-- The inputs of the proposal are distinct eligible inputs of the view, in named input classes
  and in lock classes of the policy. -/
  selection : q.namedPart.EligibleSelection v P.notes P.attempt.outputs
  /-- The proposal has at least one input. -/
  exists_input : ∃ k, 0 < P.candidate.counts k

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {stage : ClassStage}
  {s : SelectedInputs} {P : Proposal} {reports : EverythingReports}

/-! ## The selected inputs of a stage -/

/-- The selected inputs of the first stage: the notes of the exact classes come from the lists by
age, the use is that of their excess, and the counts are the numbers of eligible inputs. -/
theorem of_firstStage_eq_some (h : q.firstStage lists = .ok (some s)) :
    q.exactNotes? (lists.eligibleByAge q.locks) = some s.exactNotes ∧
      q.exactUse? s.exactNotes = some s.use ∧ s.counts = q.allPart.eligibleCounts lists := by
  unfold firstStage at h
  split at h
  next => nomatch h
  next notes hnotes =>
    split at h
    next => nomatch h
    next use huse =>
      unfold firstStageWith at h
      dsimp only at h
      split at h
      next =>
        split at h
        next => nomatch h
        next c hprice =>
          split at h
          next =>
            cases h
            exact ⟨hnotes, huse, ((CountSelection.price_eq_ok_iff ..).mp hprice).1⟩
          next => nomatch h
      next => nomatch h

/-- The selected inputs of the second stage: the notes and the use are those of the second
selection, and the counts are those of its kept choice, with the numbers of eligible inputs of the
classes with `everything`. -/
theorem of_secondStage_eq_selected (h : q.secondStage lists = .selected s) :
    q.SecondInputs lists s.exactNotes s.use ∧
      ∃ c, (q.secondSelection lists s.exactNotes s.use.mode).select = .ok (some c) ∧
        s.counts = fun k => c.counts k + q.everythingPart.eligibleCounts lists k := by
  unfold secondStage at h
  split at h
  next => nomatch h
  next notes hnotes =>
    split at h
    next => nomatch h
    next use huse =>
      unfold secondStageWith at h
      dsimp only at h
      split at h
      next => nomatch h
      next =>
        split at h
        next => nomatch h
        next => nomatch h
        next c hselect =>
          cases h
          exact ⟨⟨hnotes, huse⟩, c, hselect, rfl⟩

/-! ## The inputs in the view -/

/-- The notes of the exact classes are distinct eligible notes of the view, for the lists of either
stage. The value pool `x` is an exact class. -/
theorem exactNotes_eligible (ha : q.Assumptions lists v) {notes : Pool → List Note}
    (hnotes : q.exactNotes? (q.exactLists lists stage) = some notes) {x : Pool}
    (hx : 0 < q.exactAmount x) :
    q.namedPart.namedPool x = true ∧ Note.DistinctPositions (notes x) ∧
      ∀ note ∈ notes x, note ∈ (v x).eligibleFor q.locks q.params.floor := by
  have hnamed := namedPool_of_exactAmount_pos ha hx
  have hlist : ∃ order : NoteOrder, (q.exactLists lists stage x).Sublist
      ((v x).orderWhere order q.locks fun note => decide (q.params.floor < note.value)) := by
    cases stage with
    | first =>
      refine ⟨.oldestFirst, ?_⟩
      show (lists.eligibleByAge q.locks x).Sublist _
      rw [SearchLists.eligibleByAge_congr ha.agrees.notes hnamed (List.mem_singleton_self _),
        SearchLists.eligibleByAge, WalletView.oldestFirst_searchLists_notes]
      exact List.take_sublist _ _
    | second =>
      refine ⟨.mostValuableFirst, ?_⟩
      show (lists.eligibleByValue q.params q.locks x).Sublist _
      rw [show lists.eligibleByValue q.params q.locks x = _ from
        AllFundsRequest.eligibleByValue_eq (q := q.namedPart) ha.agrees hnamed]
      exact List.take_sublist _ _
  obtain ⟨order, hsub⟩ := hlist
  obtain ⟨_, htake⟩ := fewestNotesWorth?_eq_some_iff.mp (exactNotes?_eq_some_iff.mp hnotes x)
  have hsub : (notes x).Sublist _ := (htake ▸ List.take_sublist _ _ :
    (notes x).Sublist (q.exactLists lists stage x)).trans hsub
  exact ⟨hnamed, Note.DistinctPositions.sublist hsub
      (((v x).distinctPositions_notesWhere q.locks _).perm ((v x).orderWhere_perm ..).symm),
    fun note hnote => ((v x).orderWhere_perm ..).mem_iff.mp (hsub.subset hnote)⟩

/-- Of a value pool, the selected inputs have notes of an exact class, or first notes of a class
with "all", and never both. -/
theorem notesOf_cases (hs : q.IsSelection lists s)
    (hnotes : q.exactNotes? (q.exactLists lists stage) = some s.exactNotes) (x : Pool) :
    (0 < q.exactAmount x ∧ q.notesOf lists s x = s.exactNotes x) ∨
      (q.exactAmount x = 0 ∧ q.notesOf lists s x = q.allPart.firstNotes lists s.counts x) := by
  cases Nat.eq_zero_or_pos (q.exactAmount x) with
  | inl hzero =>
    refine Or.inr ⟨hzero, ?_⟩
    rw [notesOf, eq_nil_of_exactAmount_eq_zero hnotes hzero, List.append_nil]
  | inr hpos =>
    refine Or.inl ⟨hpos, ?_⟩
    have hcount : s.counts (.notes x) = 0 := Nat.eq_zero_of_not_pos fun hk =>
      Nat.ne_of_gt hpos (ClassTake.exactAmount_of_isAll
        ((notes_mem_over_iff x).mp (hs.mem_classes _ hk)).2)
    rw [notesOf, AllFundsRequest.firstNotes, hcount, List.take_zero, List.nil_append]

/-- The selected inputs of a stage are distinct eligible inputs of the view. -/
theorem eligibleSelection_notesOf (ha : q.Assumptions lists v) (hs : q.IsSelection lists s)
    (hnotes : q.exactNotes? (q.exactLists lists stage) = some s.exactNotes) :
    q.namedPart.EligibleSelection v (q.notesOf lists s) (q.outputsOf lists s) := by
  have hall := AllFundsRequest.eligibleSelection_first ha.allPart.agrees hs.mem_classes
  refine ⟨fun x => ?_, fun x note hnote => ?_, hall.outpoints_nodup, fun o ho => ?_⟩
  · rcases notesOf_cases hs hnotes x with ⟨hx, heq⟩ | ⟨_, heq⟩ <;> rw [heq]
    · exact (exactNotes_eligible ha hnotes hx).2.1
    · exact hall.distinctPositions x
  · rcases notesOf_cases hs hnotes x with ⟨hx, heq⟩ | ⟨_, heq⟩ <;> rw [heq] at hnote
    · obtain ⟨hnamed, _, hmem⟩ := exactNotes_eligible ha hnotes hx
      exact ⟨hnamed, hmem note hnote⟩
    · obtain ⟨hpool, hmem⟩ := hall.mem_notes x note hnote
      exact ⟨(AllFundsRequest.notes_mem_classes_iff _ x).mp (mem_namedPart_of_mem_allPart
        ((AllFundsRequest.notes_mem_classes_iff _ x).mpr hpool)), hmem⟩
  · obtain ⟨hclass, hmem⟩ := hall.mem_outputs o ho
    exact ⟨(AllFundsRequest.transparent_mem_classes_iff _ _).mp (mem_namedPart_of_mem_allPart
      ((AllFundsRequest.transparent_mem_classes_iff _ _).mpr hclass)), hmem⟩

/-! ## The first proposal has the facts -/

/-- The proposal of selected inputs has exactly these inputs. When `P` is the proposal of `s`, its
notes and its transparent inputs are those of `s`, its candidate is that of `s`, and its change mode
is that of the use of the excess. Its attempt has the source value pools of the candidate, all lock
classes of the policy together, and the kind `general`. -/
theorem of_proposal?_eq_some (h : q.proposal? lists s = some P) :
    P.notes = q.notesOf lists s ∧ P.attempt.outputs = q.outputsOf lists s ∧
      P.candidate = q.candidateOf lists s ∧ P.changeMode = s.use.mode ∧
      P.attempt.sources = P.candidate.sources ∧ P.attempt.locks = q.locks ∧
      P.attempt.kind = .general := by
  obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp h
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- The spend counts of selected inputs: in each input class, the first inputs of the class and the
notes of the exact classes. -/
theorem IsSelection.counts_candidateOf (hs : q.IsSelection lists s) (k : InputClass) :
    (q.candidateOf lists s).counts k =
      s.counts k + (Candidate.ofNotes s.exactNotes []).counts k := by
  rw [candidateOf_eq_firstSelection hs.mem_classes hs.le_lengths s.use.mode]
  rfl

/-- A class with `everything` has the same number of eligible inputs in the part with "all" as in
the part with `everything`: it is no class with `maxSpendable`. -/
theorem eligibleCounts_allPart_of_mem_everything {k : InputClass}
    (hk : k ∈ q.everythingPart.classes) :
    q.allPart.eligibleCounts lists k = q.everythingPart.eligibleCounts lists k := by
  rw [eligibleCounts_allPart, show q.maxSpendablePart.eligibleCounts lists k = 0 from
    ite_eq_right fun hmax => not_mem_everything_of_mem_maxSpendable k hmax hk, Nat.zero_add]

/-- The selected inputs of the first stage have the facts of a stage. -/
theorem isAnswer_of_firstStage (ha : q.Assumptions lists v)
    (hpasses : q.PassesBeforeSelection reports lists) (hstage : q.firstStage lists = .ok (some s))
    (hs : q.IsSelection lists s) (hle : (q.leastValue : Int) ≤ q.valueOf lists s)
    (hP : q.proposal? lists s = some P) : q.IsAnswer lists v .first s P := by
  obtain ⟨hnotes, _, hcounts⟩ := of_firstStage_eq_some hstage
  obtain ⟨hPnotes, hPoutputs, hcandidate, _⟩ := of_proposal?_eq_some hP
  exact
    { toIsSelection := hs
      givenBy := hstage
      notes_eq := hnotes
      counts_everything := fun k hk => by
        rw [hcounts, eligibleCounts_allPart_of_mem_everything hk]
      counts_first := fun _ => hcounts
      leastValue_le := hle
      proposal_eq := hP
      selection := by
        rw [hPnotes, hPoutputs]
        exact eligibleSelection_notesOf (stage := .first) ha hs hnotes
      exists_input := by
        rw [hcandidate]
        rcases hpasses.exists_input with ⟨x, hx⟩ | ⟨k, hk⟩
        · refine ⟨.notes x, ?_⟩
          rw [hs.counts_candidateOf]
          refine Nat.lt_of_lt_of_le (Nat.pos_of_ne_zero fun hzero => ?_) (Nat.le_add_left ..)
          have hworth := exactAmount_le_valueSum hnotes x
          rw [List.eq_nil_of_length_eq_zero hzero] at hworth
          exact Nat.not_lt_of_le hworth hx
        · refine ⟨k, ?_⟩
          rw [hs.counts_candidateOf, hcounts]
          exact Nat.lt_of_lt_of_le hk (Nat.le_add_right ..) }

/-- The selected inputs of the second stage have the facts of a stage. -/
theorem isAnswer_of_secondStage (ha : q.Assumptions lists v)
    (hfirst : q.firstStage lists = .ok none) (hstage : q.secondStage lists = .selected s)
    (hs : q.IsSelection lists s) (hle : (q.leastValue : Int) ≤ q.valueOf lists s)
    (hP : q.proposal? lists s = some P) : q.IsAnswer lists v .second s P := by
  obtain ⟨hsecond, c, hselect, hcounts⟩ := of_secondStage_eq_selected hstage
  obtain ⟨hPnotes, hPoutputs, hcandidate, _⟩ := of_proposal?_eq_some hP
  obtain ⟨_, _, hsplit, _⟩ := CountSelection.select_eq_some hselect
  obtain ⟨_, ⟨k, hk⟩, hclasses, _⟩ := CountSelection.of_mem_takenChoices
    (AllFundsRequest.nodup_classes q.maxSpendablePart)
    (hsplit ▸ List.mem_append_right _ List.mem_cons_self)
  exact
    { toIsSelection := hs
      givenBy := ⟨hfirst, hstage⟩
      notes_eq := hsecond.notes_eq
      counts_everything := fun j hj => by
        rw [hcounts]
        dsimp only
        rw [Nat.eq_zero_of_not_pos fun hpos =>
          not_mem_everything_of_mem_maxSpendable j (hclasses j hpos) hj, Nat.zero_add]
      counts_first := fun h => nomatch h
      leastValue_le := hle
      proposal_eq := hP
      selection := by
        rw [hPnotes, hPoutputs]
        exact eligibleSelection_notesOf (stage := .second) ha hs hsecond.notes_eq
      exists_input := by
        rw [candidateOf_eq_secondSelection hclasses] at hk
        rw [hcandidate, candidateOf_eq_firstSelection hs.mem_classes hs.le_lengths s.use.mode,
          hcounts]
        exact ⟨k, hk⟩ }

/-- A proposal of the function has the facts of the first proposal.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`), and the function returns the proposal
`P`.

Conclusion: `P` has the facts of `ClassRequest.IsAnswer`, for some stage and some selected inputs.
These selected inputs are the value of the stages (`ClassRequest.step`). -/
theorem exists_isAnswer (ha : q.Assumptions lists v)
    (h : q.outcome reports lists = .ok (.result P)) :
    ∃ stage s, q.step reports lists = .selected s ∧ q.IsAnswer lists v stage s P := by
  rw [outcome_eq_stepOutcome ha] at h
  obtain ⟨s, hstep, hle, hP⟩ := stepOutcome_eq_result (Except.ok.inj h)
  refine Exists.elim ?_ fun stage h => ⟨stage, s, hstep, h⟩
  cases hbefore : q.reasonBeforeSelection? reports lists with
  | some reason =>
    simp only [step, hbefore] at hstep
    nomatch hstep
  | none =>
    have hpasses := reasonBeforeSelection?_eq_none_iff.mp hbefore
    rcases firstStage_cases ha with ⟨s', hstage, hs, _⟩ | ⟨hstage, hfirst⟩ | ⟨hstage, _⟩
    · simp only [step, hbefore, hstage] at hstep
      cases hstep
      exact ⟨.first, isAnswer_of_firstStage ha hpasses hstage hs hle hP⟩
    · rw [step_eq_secondStage ha hpasses hfirst] at hstep
      rcases secondStage_cases ha hpasses hfirst with
        ⟨_, hsecond, _⟩ | ⟨_, _, _, _, hsecond, hs, _⟩ | hsecond
      · nomatch hsecond.symm.trans hstep
      · cases hsecond.symm.trans hstep
        exact ⟨.second, isAnswer_of_secondStage ha hstage hsecond hs hle hP⟩
      · nomatch hsecond.symm.trans hstep
    · simp only [step, hbefore, hstage] at hstep
      nomatch hstep

end ClassRequest

end InputSelection
