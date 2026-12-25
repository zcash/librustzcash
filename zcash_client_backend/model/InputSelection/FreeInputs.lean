import InputSelection.FreeInputStep

/-!
# The free inputs of a proposal

This module defines the procedure by which the wallet adds free inputs to the unswept proposal of a
result (`SearchContext.addFreeInputs`). The wallet goes through the value pools in which it looks
for free inputs (`SearchContext.searchesFreeInputs`), in the pool order. For the inputs of each of
them (`SearchContext.stepInputs`), it makes the step of one input class
(`SearchContext.freeInputStep`) on the proposal that it kept from the steps before, starting with
the unswept proposal. The value of the procedure is the proposal with free inputs. The procedure has
no error: when no new candidate of a value pool passes the tests, the wallet keeps the proposal that
it had.

The module holds these theorems, for every unswept proposal:

* the facts of the free inputs of every proposal that the wallet keeps
  (`SearchContext.FreeInputsKept`): its change mode is the change mode `m` of the unswept proposal,
  the mode fee of `m` for its spend counts is the mode fee of the unswept proposal, and its
  transaction pays at most the fee of the unswept proposal;
* with them, the facts of the procedure (`SearchContext.FreeInputsFold`,
  `SearchContext.addFreeInputs_fold`): the notes of each value pool are the notes of the result
  followed by first notes of the list of the free inputs of that value pool, and the proposal is the
  unswept proposal, or has other notes than the result, spends the same transparent outputs and
  passes the tests of a candidate with further inputs. The facts hold after a step
  (`SearchContext.FreeInputsFold.freeInputStep`) for notes of a value pool whose first notes extend
  the notes of the result (`SearchContext.TrialsExtend`). The dust notes of a value pool that the
  wallet has not gone through are such notes (`SearchContext.FreeInputsFold.trialsExtend_notes`).
  The theorem says nothing of a step with a transparent output: `SearchContext.TrialsExtend` does
  not hold for it (`SearchContext.FreeInputsFold.ofClass_of_trialsExtend`);
* each new candidate of a step, with a count from 1 to the greatest number of further spends, has
  the mode fee of the unswept proposal (`SearchContext.FreeInputsKept.modeFee_trial`);
* the proposal with free inputs is the unswept proposal or has more notes than the result in some
  value pool (`SearchContext.addFreeInputs_eq_or_lt`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The procedure -/

/-- The proposal with free inputs. The argument `sc` is the fixed context, `lists` is the note lists
of the search, `splits?` is the optional lists with splits, `a` and `notes` are the attempt and the
notes of the result, and `m` and `b` are the change mode and the balance of the unswept proposal.
Write `F` for the mode fee of `m` for the spend counts of `Candidate.ofNotes notes a.outputs`, in
the rule context of `a`. The wallet starts with the unswept proposal: the attempt `a`, the notes
`notes`, the change mode `m` and the balance `b`. It makes the step
`sc.freeInputStep splits? a m F b.feePaid` for the inputs `sc.stepInputs lists a m`, in order. The
bound on the fee is the fee of the unswept proposal for every step, also after the wallet has kept a
candidate that pays less. -/
def addFreeInputs (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) : Proposal :=
  (sc.stepInputs lists a m).foldl
    (sc.freeInputStep splits? a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
      b.feePaid)
    { attempt := a, notes := notes, changeMode := m, balance := b }

/-! ## The facts of a kept proposal -/

/-- The facts of the free inputs of a proposal that the wallet keeps. The argument `sc` is the fixed
context, `a` and `notes` are the attempt and the notes of the result, `m` and `b` are the change
mode and the balance of the unswept proposal, and `P` is the kept proposal. The structure holds
three facts: the change mode of `P` is `m`; the mode fee of `m` for the spend counts of the
candidate of `P` is the mode fee of `m` for the spend counts of `Candidate.ofNotes notes a.outputs`,
in the rule context of `a`; and the transaction of `P` pays at most the fee of `b`
(`TransactionBalance.PaysAtMost`). -/
structure FreeInputsKept (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) (P : Proposal) : Prop where
  /-- The change mode is the change mode of the unswept proposal. -/
  changeMode_eq : P.changeMode = m
  /-- The mode fee is the mode fee of the unswept proposal. -/
  modeFee_eq : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts =
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts
  /-- The transaction pays at most the fee of the unswept proposal. -/
  paysAtMost : P.balance.PaysAtMost b.feePaid.val

/-- The facts of a proposal in the procedure. The argument `sc` is the fixed context, `lists` is the
note lists of the search, `splits?` is the optional lists with splits, `a` and `notes` are the
attempt and the notes of the result, `m` and `b` are the change mode and the balance of the unswept
proposal, and `P` is the kept proposal. The structure holds three facts: the facts of the free
inputs (`SearchContext.FreeInputsKept`); the notes of each value pool are the notes of the result
followed by first notes of the list of the free inputs of that value pool; and `P` is the unswept
proposal, or `P` has other inputs than the result (`Proposal.SameInputs`) and passes the tests of a
candidate with further inputs (`SearchContext.TestedProposal`). In both cases `P` spends the
transparent outputs that every candidate of `a` spends (`SearchContext.FreeInputsFold.outputs_eq`),
so its other inputs are notes. -/
structure FreeInputsFold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) (P : Proposal) :
    Prop where
  /-- The facts of the free inputs. -/
  kept : sc.FreeInputsKept a notes m b P
  /-- The notes are the notes of the result followed by first notes of the lists of free inputs. -/
  extendsNotes : P.ExtendsNotes notes (sc.freeInputLists lists a m)
  /-- The unswept proposal, or a proposal with other notes and the transparent outputs of the result
  that passes the tests. -/
  unswept_or_tested : P = { attempt := a, notes := notes, changeMode := m, balance := b } ∨
    (¬ P.SameInputs a notes ∧ sc.TestedProposal splits? a P)

variable {sc : SearchContext} {lists : SearchLists}
  {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-- The unswept proposal has the facts of a proposal in the procedure. -/
theorem freeInputsFold_init (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists splits? a notes m b
      { attempt := a, notes := notes, changeMode := m, balance := b } where
  kept := { changeMode_eq := rfl, modeFee_eq := rfl, paysAtMost := Nat.le_refl _ }
  extendsNotes := fun _ => ⟨0, by rw [List.take_zero, List.append_nil]⟩
  unswept_or_tested := Or.inl rfl

/-- A proposal in the procedure spends the transparent outputs of the result: if `P` has the facts
of a proposal in the procedure, then `P.attempt.outputs = a.outputs`. -/
theorem FreeInputsFold.outputs_eq {P : Proposal}
    (hk : sc.FreeInputsFold lists splits? a notes m b P) : P.attempt.outputs = a.outputs := by
  rcases hk.unswept_or_tested with heq | ⟨_, htested⟩
  · rw [heq]
  · exact htested.outputs_eq

/-- The mode fee of the new candidates of a step. Let `P` have the facts of the free inputs, let
every transparent output of the inputs `s` have the class of `s`, and let `j` be a count from 1 to
the greatest number of further spends (`SearchContext.freeCount`). Then `j` is at most the number of
the inputs `s`, and the mode fee of `m` for the spend counts of the new candidate with the first `j`
of them is the mode fee of the unswept proposal. -/
theorem FreeInputsKept.modeFee_trial {P : Proposal} (hk : sc.FreeInputsKept a notes m b P)
    {s : ClassInputs} (hs : s.OfClass) {j : Nat} (hj1 : 1 ≤ j)
    (hjk : j ≤ sc.freeCount a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts) P.candidate.counts s.cls s.length) :
    j ≤ s.length ∧
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes ((s.take j).addNotes P.notes)
            ((s.take j).addOutputs P.attempt.outputs)).counts =
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts := by
  have hjn : j ≤ s.length := Nat.le_trans hjk (freeCount_le ..)
  refine ⟨hjn, ?_⟩
  have hkF := sameModeFee_freeCount_of_pos (Nat.lt_of_lt_of_le hj1 hjk)
  obtain ⟨_, hFle⟩ := (sc.sameModeFee_eq_true_iff ..).mp hkF
  have h0 := (sc.sameModeFee_zero_iff a m _ P.candidate.counts s.cls).mpr ⟨hk.modeFee_eq, hFle⟩
  obtain ⟨hfee, _⟩ := (sc.sameModeFee_eq_true_iff ..).mp
    ((sameModeFee_iff_le_freeCount h0 hjn).mpr hjk)
  rw [ClassInputs.counts_add (hs.take j), ClassInputs.cls_take,
    ClassInputs.length_take_of_le hjn]
  exact hfee

/-- The first notes of a step extend the notes of the result. The argument `sc` is the fixed
context, `lists` is the note lists of the search, `a` and `notes` are the attempt and the notes of
the result, `m` is the change mode of the unswept proposal, `P` is the kept proposal, and `s` is the
inputs of the step. The proposition is about every count `j` from 1 to the number of the inputs, and
every proposal `Q` with the notes and the transparent outputs of `P` and the first `j` inputs of
`s`. The notes of `Q` in each value pool are the notes of the result followed by first notes of the
list of the free inputs of that value pool. The transparent outputs of `Q` are those that every
candidate of `a` spends. The inputs of `Q` are not those of the result (`Proposal.SameInputs`). A
proposal `P` in the procedure spends the transparent outputs of the result. So for such a `P` the
proposition is false when `s` has a transparent output, and it is about notes of a value pool. -/
def TrialsExtend (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (P : Proposal) (s : ClassInputs) : Prop :=
  ∀ j, 1 ≤ j → j ≤ s.length → ∀ Q : Proposal, Q.notes = (s.take j).addNotes P.notes →
    Q.attempt.outputs = (s.take j).addOutputs P.attempt.outputs →
      Q.ExtendsNotes notes (sc.freeInputLists lists a m) ∧ Q.attempt.outputs = a.outputs ∧
        ¬ Q.SameInputs a notes

/-- The inputs of a step whose first inputs extend those of the result have no transparent output.
Let `P` have the facts of a proposal in the procedure, and let `SearchContext.TrialsExtend` hold for
`P` and `s`. Then every transparent output of `s` has the class of `s`, because there is none. -/
theorem FreeInputsFold.ofClass_of_trialsExtend {P : Proposal}
    (hk : sc.FreeInputsFold lists splits? a notes m b P) {s : ClassInputs}
    (htrial : sc.TrialsExtend lists a notes m P s) : s.OfClass :=
  .of_addOutputs_eq (os := P.attempt.outputs) fun hn =>
    (htrial 1 (Nat.le_refl 1) hn
      { P with
        attempt := { P.attempt with outputs := (s.take 1).addOutputs P.attempt.outputs }
        notes := (s.take 1).addNotes P.notes } rfl rfl).2.1.trans hk.outputs_eq.symm

/-- The first dust notes of a value pool extend the notes of the result. Let `P` have the facts of a
proposal in the procedure and the notes of the result in the value pool `p`, and let the wallet look
for free inputs in `p`. Then `SearchContext.TrialsExtend` holds for the dust notes of `p`. -/
theorem FreeInputsFold.trialsExtend_notes {P : Proposal}
    (hk : sc.FreeInputsFold lists splits? a notes m b P) {p : Pool}
    (hsearch : sc.searchesFreeInputs a m p = true) (hfresh : P.notes p = notes p) :
    sc.TrialsExtend lists a notes m P (.notes p (sc.dustIn lists a p)) := by
  intro j hj1 hjn Q hQ hQoutputs
  change Q.notes = Note.appendIn P.notes p ((sc.dustIn lists a p).take j) at hQ
  refine ⟨fun x => ?_, hQoutputs.trans hk.outputs_eq, fun ⟨hsame, _⟩ => ?_⟩
  · rw [hQ]
    by_cases hx : x = p
    · rw [hx, Note.appendIn_self, hfresh, freeInputLists_of_searches hsearch]
      exact ⟨j, rfl⟩
    · rw [Note.appendIn_of_ne hx]
      exact hk.extendsNotes x
  · have hlen := congrArg List.length (congrFun (hQ.symm.trans hsame) p)
    rw [Note.appendIn_self, hfresh, List.length_append, List.length_take_of_le hjn] at hlen
    omega

/-- The facts of a proposal in the procedure hold after a step. Let `P` have the facts, and let the
first notes of `s` extend the notes of the result (`SearchContext.TrialsExtend`). Then the proposal
after the step of `s` has the facts. The second hypothesis does not hold when `s` has a transparent
output. -/
theorem FreeInputsFold.freeInputStep {P : Proposal}
    (hk : sc.FreeInputsFold lists splits? a notes m b P) {s : ClassInputs}
    (htrial : sc.TrialsExtend lists a notes m P s) :
    sc.FreeInputsFold lists splits? a notes m b
      (sc.freeInputStep splits? a m
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts)
        b.feePaid P s) := by
  cases hkept : sc.keptSearch splits? a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
      b.feePaid P s with
  | none =>
    rw [freeInputStep_of_none hkept]
    exact hk
  | some r =>
    obtain ⟨j, b'⟩ := r
    obtain ⟨hj1, hjk, ⟨htests, hfee⟩, _⟩ := (keptSearch_eq_some_iff ..).mp hkept
    rw [freeInputStep_of_some hkept]
    obtain ⟨hjn, hmodeFee⟩ := hk.kept.modeFee_trial (hk.ofClass_of_trialsExtend htrial) hj1 hjk
    obtain ⟨hnotes, houtputs, hne⟩ := htrial j hj1 hjn
      (Proposal.withNotes a ((s.take j).addNotes P.notes) m b'
        ((s.take j).addOutputs P.attempt.outputs)) rfl rfl
    change (s.take j).addOutputs P.attempt.outputs = a.outputs at houtputs
    rw [houtputs] at htests hmodeFee hnotes hne ⊢
    exact
      { kept := { changeMode_eq := rfl, modeFee_eq := hmodeFee, paysAtMost := hfee }
        extendsNotes := hnotes
        unswept_or_tested := Or.inr ⟨hne, { attempt_eq := rfl, tests := htests }⟩ }

/-- The facts of a proposal in the procedure hold after the steps of a list of value pools. Let the
list `ps` have no duplicates, let the wallet look for free inputs in every value pool of `ps`, let
`P` have the facts, and let `P` have the notes of the result in every value pool of `ps`. Then the
proposal after the steps of the dust notes of `ps` in order has the facts. -/
theorem freeInputsFold_foldl :
    ∀ (ps : List Pool) (P : Proposal), ps.Nodup →
      (∀ x ∈ ps, sc.searchesFreeInputs a m x = true) → (∀ x ∈ ps, P.notes x = notes x) →
      sc.FreeInputsFold lists splits? a notes m b P →
      sc.FreeInputsFold lists splits? a notes m b
        ((ps.map fun x => ClassInputs.notes x (sc.dustIn lists a x)).foldl
          (sc.freeInputStep splits? a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)
            b.feePaid) P)
  | [], _, _, _, _, hk => hk
  | p :: rest, P, hnd, hsearch, hfresh, hk => by
    rw [List.map_cons, List.foldl_cons]
    obtain ⟨hnot, hnd'⟩ := List.nodup_cons.mp hnd
    refine freeInputsFold_foldl rest _ hnd' (fun x hx => hsearch x (List.mem_cons_of_mem p hx))
      (fun x hx => ?_) (hk.freeInputStep (hk.trialsExtend_notes
        (hsearch p List.mem_cons_self) (hfresh p List.mem_cons_self)))
    have hxp : p ≠ x := fun h => hnot (h ▸ hx)
    rw [freeInputStep_notes_of_ne (s := .notes p _) (InputClass.notes_ne_notes hxp)]
    exact hfresh x (List.mem_cons_of_mem p hx)

/-- The proposal with free inputs has the facts of a proposal in the procedure. -/
theorem addFreeInputs_fold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists splits? a notes m b (sc.addFreeInputs lists splits? a notes m b) :=
  freeInputsFold_foldl _ _ (Pool.all_nodup.filter _) (fun _ hx => (List.mem_filter.mp hx).2)
    (fun _ _ => rfl) (freeInputsFold_init sc lists splits? a notes m b)

/-- The proposal with free inputs is the unswept proposal, or it has more notes than the result in
some value pool. -/
theorem addFreeInputs_eq_or_lt (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.addFreeInputs lists splits? a notes m b =
        { attempt := a, notes := notes, changeMode := m, balance := b } ∨
      ∃ x, (notes x).length < ((sc.addFreeInputs lists splits? a notes m b).notes x).length := by
  have hk := sc.addFreeInputs_fold lists splits? a notes m b
  rcases hk.unswept_or_tested with heq | ⟨hne, _⟩
  · exact Or.inl heq
  · refine Or.inr ?_
    apply Decidable.byContradiction
    intro hnone
    refine hne ⟨?_, hk.outputs_eq⟩
    funext x
    obtain ⟨j, hx⟩ := hk.extendsNotes x
    have hle : ¬ (notes x).length <
        ((sc.addFreeInputs lists splits? a notes m b).notes x).length := fun h => hnone ⟨x, h⟩
    have hlen := congrArg List.length hx
    rw [List.length_append] at hlen
    have htake : (sc.freeInputLists lists a m x).take j = [] :=
      List.eq_nil_of_length_eq_zero (by omega)
    rw [hx, htake, List.append_nil]

end SearchContext

end InputSelection
