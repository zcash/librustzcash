import InputSelection.FreeInputStep

/-!
# The free inputs of a proposal

This module defines the procedure by which the wallet adds free inputs to the unswept proposal of a
result (`SearchContext.addFreeInputs`). The wallet goes through the value pools in which it looks
for free inputs (`SearchContext.searchesFreeNotes`), in the pool order, and then through the
transparent input classes among whose outputs it does so (`SearchContext.freeOutputClasses`), in
their order. It goes through each value pool and each class once. For the inputs of each of them
(`SearchContext.stepInputs`), it makes the step of one input class (`SearchContext.freeInputStep`)
on the proposal that it kept from the steps before, starting with the unswept proposal. The value of
the procedure is the proposal with free inputs. The procedure has no error: when no new candidate of
a step passes the tests, the wallet keeps the proposal that it had.

The module holds these theorems, for every unswept proposal:

* the facts of the free inputs of every proposal that the wallet keeps
  (`SearchContext.FreeInputsKept`): its change mode is the change mode `m` of the unswept proposal,
  the mode fee of `m` for its spend counts is the mode fee of the unswept proposal, and its
  transaction pays at most the fee of the unswept proposal;
* with them, the facts of the procedure (`SearchContext.FreeInputsFold`,
  `SearchContext.addFreeInputs_fold`): the notes of each value pool are the notes of the result
  followed by first notes of the list of the free inputs of that value pool; the transparent outputs
  are those of the result followed by first uneconomic outputs of each class, in the order of the
  classes; and the proposal is the unswept proposal, or has other inputs than the result and passes
  the tests of a candidate with further inputs. The facts hold after a step
  (`SearchContext.FreeInputsFold.freeInputStep`) for inputs whose first ones extend the inputs of
  the result (`SearchContext.TrialsExtend`), such as the dust notes of a value pool or the
  uneconomic outputs of a class that the wallet has not gone through
  (`SearchContext.FreeInputsFold.trialsExtend_notes`,
  `SearchContext.FreeInputsFold.trialsExtend_outputs`);
* each new candidate of a step, with a count from 1 to the greatest number of further spends, has
  the mode fee of the unswept proposal (`SearchContext.FreeInputsKept.modeFee_trial`);
* the proposal with free inputs is the unswept proposal, or has more notes than the result in some
  value pool or more transparent outputs than the result (`SearchContext.addFreeInputs_eq_or_lt`).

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
proposal, `classes` is the transparent input classes that the wallet has gone through, in order, and
`P` is the kept proposal. The structure holds four facts: the facts of the free inputs
(`SearchContext.FreeInputsKept`); the notes of each value pool are the notes of the result followed
by first notes of the list of the free inputs of that value pool; the transparent outputs are those
that every candidate of `a` spends, followed by first uneconomic outputs of each class of `classes`,
in order; and `P` is the unswept proposal, or `P` has other inputs than the result
(`Proposal.SameInputs`) and passes the tests of a candidate with further inputs
(`SearchContext.TestedProposal`). -/
structure FreeInputsFold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance)
    (classes : List TransparentClass) (P : Proposal) : Prop where
  /-- The facts of the free inputs. -/
  kept : sc.FreeInputsKept a notes m b P
  /-- The notes are the notes of the result followed by first notes of the lists of free inputs. -/
  extendsNotes : P.ExtendsNotes notes (sc.freeNoteLists lists a m)
  /-- The transparent outputs are those of the result followed by first uneconomic outputs of each
  class. -/
  extendsOutputs : P.ExtendsOutputs a.outputs classes (sc.uneconomicOutputsIn lists a)
  /-- The unswept proposal, or a proposal with other inputs that passes the tests. -/
  unswept_or_tested : P = { attempt := a, notes := notes, changeMode := m, balance := b } ∨
    (¬ P.SameInputs a notes ∧ sc.TestedProposal splits? a P)

variable {sc : SearchContext} {lists : SearchLists}
  {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-- The unswept proposal has the facts of a proposal in the procedure, before the wallet goes
through a transparent input class. -/
theorem freeInputsFold_init (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists splits? a notes m b []
      { attempt := a, notes := notes, changeMode := m, balance := b } where
  kept := { changeMode_eq := rfl, modeFee_eq := rfl, paysAtMost := Nat.le_refl _ }
  extendsNotes := fun _ => ⟨0, by rw [List.take_zero, List.append_nil]⟩
  extendsOutputs := Proposal.extendsOutputs_of_eq rfl _ _
  unswept_or_tested := Or.inl rfl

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

/-- The first inputs of a step extend the inputs of the result. The argument `sc` is the fixed
context, `lists` is the note lists of the search, `a` and `notes` are the attempt and the notes of
the result, `m` is the change mode of the unswept proposal, `classes` is the transparent input
classes that the wallet has gone through after the step, `P` is the kept proposal before the step,
and `s` is the inputs of the step. The proposition is about every count `j` from 1 to the number of
the inputs, and every proposal `Q` with the notes and the transparent outputs of `P` and the first
`j` inputs of `s`. The notes of `Q` in each value pool are the notes of the result followed by first
notes of the list of the free inputs of that value pool. The transparent outputs of `Q` are those
that every candidate of `a` spends, followed by first uneconomic outputs of each class of `classes`,
in order. The inputs of `Q` are not those of the result (`Proposal.SameInputs`). -/
def TrialsExtend (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (classes : List TransparentClass) (P : Proposal)
    (s : ClassInputs) : Prop :=
  ∀ j, 1 ≤ j → j ≤ s.length → ∀ Q : Proposal, Q.notes = (s.take j).addNotes P.notes →
    Q.attempt.outputs = (s.take j).addOutputs P.attempt.outputs →
      Q.ExtendsNotes notes (sc.freeNoteLists lists a m) ∧
        Q.ExtendsOutputs a.outputs classes (sc.uneconomicOutputsIn lists a) ∧ ¬ Q.SameInputs a notes

/-- The first dust notes of a value pool extend the inputs of the result. Let `P` have the facts of
a proposal in the procedure and the notes of the result in the value pool `p`, and let the wallet
look for free inputs in `p`. Then `SearchContext.TrialsExtend` holds for the dust notes of `p` and
the same classes. -/
theorem FreeInputsFold.trialsExtend_notes {P : Proposal} {classes : List TransparentClass}
    (hk : sc.FreeInputsFold lists splits? a notes m b classes P) {p : Pool}
    (hsearch : sc.searchesFreeNotes a m p = true) (hfresh : P.notes p = notes p) :
    sc.TrialsExtend lists a notes m classes P (.notes p (sc.dustIn lists a p)) := by
  intro j hj1 hjn Q hQ hQoutputs
  change Q.notes = Note.appendIn P.notes p ((sc.dustIn lists a p).take j) at hQ
  change Q.attempt.outputs = P.attempt.outputs at hQoutputs
  refine ⟨fun x => ?_, ?_, fun ⟨hsame, _⟩ => ?_⟩
  · rw [hQ]
    by_cases hx : x = p
    · rw [hx, Note.appendIn_self, hfresh, freeNoteLists_of_searches hsearch]
      exact ⟨j, rfl⟩
    · rw [Note.appendIn_of_ne hx]
      exact hk.extendsNotes x
  · unfold Proposal.ExtendsOutputs
    rw [hQoutputs]
    exact hk.extendsOutputs
  · have hlen := congrArg List.length (congrFun (hQ.symm.trans hsame) p)
    rw [Note.appendIn_self, hfresh, List.length_append, List.length_take_of_le hjn] at hlen
    omega

/-- One more class. Let the transparent outputs of `P` be those that every candidate of `a` spends,
followed by first uneconomic outputs of each class of `classes`, let the class `t` not be in
`classes`, and let the transparent outputs of `Q` be those of `P` followed by the first `i`
uneconomic outputs of `t`. Then the transparent outputs of `Q` are those that every candidate of `a`
spends, followed by first uneconomic outputs of each class of `classes ++ [t]`. -/
theorem extendsOutputs_append {P Q : Proposal} {classes : List TransparentClass}
    (h : P.ExtendsOutputs a.outputs classes (sc.uneconomicOutputsIn lists a)) {t : TransparentClass}
    (ht : t ∉ classes) {i : Nat}
    (hQ : Q.attempt.outputs = P.attempt.outputs ++ (sc.uneconomicOutputsIn lists a t).take i) :
    Q.ExtendsOutputs a.outputs (classes ++ [t]) (sc.uneconomicOutputsIn lists a) := by
  obtain ⟨j, hj⟩ := h
  refine ⟨fun u => if u = t then i else j u, ?_⟩
  have hclasses : classes.flatMap (fun u => (sc.uneconomicOutputsIn lists a u).take (j u)) =
      classes.flatMap fun u =>
        (sc.uneconomicOutputsIn lists a u).take (if u = t then i else j u) := by
    rw [List.flatMap_def, List.flatMap_def]
    exact congrArg List.flatten (List.map_congr_left fun u hu => by
      rw [ite_eq_right fun hut : u = t => ht (hut ▸ hu)])
  rw [hQ, hj, List.flatMap_append, List.flatMap_singleton, hclasses, List.append_assoc]
  dsimp only
  rw [ite_eq_left rfl]

/-- The first uneconomic outputs of a class extend the inputs of the result. Let `P` have the facts
of a proposal in the procedure for `classes`, and let the class `t` not be in `classes`. Then
`SearchContext.TrialsExtend` holds for the uneconomic outputs of `t` and the classes
`classes ++ [t]`. -/
theorem FreeInputsFold.trialsExtend_outputs {P : Proposal} {classes : List TransparentClass}
    (hk : sc.FreeInputsFold lists splits? a notes m b classes P) {t : TransparentClass}
    (ht : t ∉ classes) :
    sc.TrialsExtend lists a notes m (classes ++ [t]) P
      (.outputs t (sc.uneconomicOutputsIn lists a t)) := by
  intro j hj1 hjn Q hQ hQoutputs
  change Q.notes = P.notes at hQ
  change Q.attempt.outputs =
    P.attempt.outputs ++ (sc.uneconomicOutputsIn lists a t).take j at hQoutputs
  refine ⟨fun x => ?_, extendsOutputs_append hk.extendsOutputs ht hQoutputs, fun ⟨_, hsame⟩ => ?_⟩
  · rw [hQ]
    exact hk.extendsNotes x
  · have hlen := congrArg List.length (hQoutputs.symm.trans hsame)
    have hle := hk.extendsOutputs.outputs_prefix.length_le
    rw [List.length_append, List.length_take_of_le hjn] at hlen
    omega

/-- The facts of a proposal in the procedure hold after a step. Let `P` have the facts for
`classes`, let every transparent output of the inputs `s` have the class of `s`, and let the first
inputs of `s` extend the inputs of the result for `classes'` (`SearchContext.TrialsExtend`). Let the
transparent outputs of `P` also be those that every candidate of `a` spends, followed by first
uneconomic outputs of each class of `classes'`. This is the third fact for `P` when the wallet keeps
no candidate of the step: `classes'` can have one more class than `classes`, with no output of it in
`P`. Then the proposal after the step of `s` has the facts for `classes'`. -/
theorem FreeInputsFold.freeInputStep {P : Proposal} {classes classes' : List TransparentClass}
    (hk : sc.FreeInputsFold lists splits? a notes m b classes P) {s : ClassInputs} (hs : s.OfClass)
    (houtputs : P.ExtendsOutputs a.outputs classes' (sc.uneconomicOutputsIn lists a))
    (htrial : sc.TrialsExtend lists a notes m classes' P s) :
    sc.FreeInputsFold lists splits? a notes m b classes'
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
    exact { hk with extendsOutputs := houtputs }
  | some r =>
    obtain ⟨j, b'⟩ := r
    obtain ⟨hj1, hjk, ⟨htests, hfee⟩, _⟩ := (keptSearch_eq_some_iff ..).mp hkept
    rw [freeInputStep_of_some hkept]
    obtain ⟨hjn, hmodeFee⟩ := hk.kept.modeFee_trial hs hj1 hjk
    obtain ⟨hnotes, houtputs', hne⟩ := htrial j hj1 hjn
      (Proposal.withNotes a ((s.take j).addNotes P.notes) m b'
        ((s.take j).addOutputs P.attempt.outputs)) rfl rfl
    exact
      { kept := { changeMode_eq := rfl, modeFee_eq := hmodeFee, paysAtMost := hfee }
        extendsNotes := hnotes
        extendsOutputs := houtputs'
        unswept_or_tested := Or.inr ⟨hne,
          { attempt_eq := rfl, outputs_prefix := houtputs'.outputs_prefix, tests := htests }⟩ }

/-- The facts of a proposal in the procedure hold after the steps of a list of value pools. Let the
list `ps` have no duplicates, let the wallet look for free inputs in every value pool of `ps`, let
`P` have the facts, and let `P` have the notes of the result in every value pool of `ps`. Then the
proposal after the steps of the dust notes of `ps` in order has the facts, for the same classes. -/
theorem freeInputsFold_notes {classes : List TransparentClass} :
    ∀ (ps : List Pool) (P : Proposal), ps.Nodup →
      (∀ x ∈ ps, sc.searchesFreeNotes a m x = true) → (∀ x ∈ ps, P.notes x = notes x) →
      sc.FreeInputsFold lists splits? a notes m b classes P →
      sc.FreeInputsFold lists splits? a notes m b classes
        ((ps.map fun x => ClassInputs.notes x (sc.dustIn lists a x)).foldl
          (sc.freeInputStep splits? a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)
            b.feePaid) P)
  | [], _, _, _, _, hk => hk
  | p :: rest, P, hnd, hsearch, hfresh, hk => by
    rw [List.map_cons, List.foldl_cons]
    obtain ⟨hnot, hnd'⟩ := List.nodup_cons.mp hnd
    refine freeInputsFold_notes rest _ hnd' (fun x hx => hsearch x (List.mem_cons_of_mem p hx))
      (fun x hx => ?_) (hk.freeInputStep trivial hk.extendsOutputs (hk.trialsExtend_notes
        (hsearch p List.mem_cons_self) (hfresh p List.mem_cons_self)))
    have hxp : p ≠ x := fun h => hnot (h ▸ hx)
    rw [freeInputStep_notes_of_ne (s := .notes p _) (InputClass.notes_ne_notes hxp)]
    exact hfresh x (List.mem_cons_of_mem p hx)

/-- The facts of a proposal in the procedure hold after the steps of a list of transparent input
classes. Let the list `classes ++ ts` have no duplicates, and let `P` have the facts for `classes`.
Then the proposal after the steps of the uneconomic outputs of `ts` in order has the facts for
`classes ++ ts`. -/
theorem freeInputsFold_outputs :
    ∀ (ts classes : List TransparentClass) (P : Proposal), (classes ++ ts).Nodup →
      sc.FreeInputsFold lists splits? a notes m b classes P →
      sc.FreeInputsFold lists splits? a notes m b (classes ++ ts)
        ((ts.map fun t => ClassInputs.outputs t (sc.uneconomicOutputsIn lists a t)).foldl
          (sc.freeInputStep splits? a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)
            b.feePaid) P)
  | [], classes, _, _, hk => by
    rw [List.append_nil]
    exact hk
  | t :: rest, classes, P, hnd, hk => by
    have ht : t ∉ classes := fun h => (List.nodup_append.mp hnd).2.2 t h t List.mem_cons_self rfl
    rw [List.append_cons] at hnd ⊢
    rw [List.map_cons, List.foldl_cons]
    exact freeInputsFold_outputs rest (classes ++ [t]) _ hnd
      (hk.freeInputStep (fun o ho => (mem_uneconomicOutputsIn_iff.mp ho).2.1)
        (extendsOutputs_append hk.extendsOutputs ht (i := 0)
          (by rw [List.take_zero, List.append_nil]))
        (hk.trialsExtend_outputs ht))

/-- The proposal with free inputs has the facts of a proposal in the procedure, for the classes
`sc.freeOutputClasses a m`. -/
theorem addFreeInputs_fold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists splits? a notes m b (sc.freeOutputClasses a m)
      (sc.addFreeInputs lists splits? a notes m b) := by
  unfold addFreeInputs stepInputs
  rw [List.foldl_append]
  exact freeInputsFold_outputs _ [] _ (sc.freeOutputClasses_nodup a m)
    (freeInputsFold_notes _ _ (Pool.all_nodup.filter _) (fun _ hx => (List.mem_filter.mp hx).2)
      (fun _ _ => rfl) (freeInputsFold_init sc lists splits? a notes m b))

/-- The proposal with free inputs is the unswept proposal, or it has more notes than the result in
some value pool, or it has more transparent outputs than the result. -/
theorem addFreeInputs_eq_or_lt (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.addFreeInputs lists splits? a notes m b =
        { attempt := a, notes := notes, changeMode := m, balance := b } ∨
      (∃ x, (notes x).length < ((sc.addFreeInputs lists splits? a notes m b).notes x).length) ∨
      a.outputs.length < (sc.addFreeInputs lists splits? a notes m b).attempt.outputs.length := by
  have hk := sc.addFreeInputs_fold lists splits? a notes m b
  rcases hk.unswept_or_tested with heq | ⟨hne, _⟩
  · exact Or.inl heq
  · refine Or.inr (Decidable.byContradiction fun hnone => hne ⟨funext fun x => ?_, ?_⟩)
    · obtain ⟨j, hx⟩ := hk.extendsNotes x
      have hle : ¬ (notes x).length <
          ((sc.addFreeInputs lists splits? a notes m b).notes x).length :=
        fun h => hnone (Or.inl ⟨x, h⟩)
      have hlen := congrArg List.length hx
      rw [List.length_append] at hlen
      have htake : (sc.freeNoteLists lists a m x).take j = [] :=
        List.eq_nil_of_length_eq_zero (by omega)
      rw [hx, htake, List.append_nil]
    · exact (hk.extendsOutputs.outputs_prefix.eq_of_length_le
        (Nat.le_of_not_lt fun h => hnone (Or.inr h))).symm

end SearchContext

end InputSelection
