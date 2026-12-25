import InputSelection.FreeInputStep

/-!
# The free inputs of a proposal

This module defines the procedure by which the wallet adds free inputs to an unswept proposal, for
any test of a new candidate (`SearchContext.addInputsBy`), and the procedure for a payment
(`SearchContext.addFreeInputs`). The wallet goes through the value pools in which it looks for free
inputs (`SearchContext.searchesFreeNotes`), in the pool order, and then through the transparent
input classes among whose outputs it does so (`SearchContext.freeOutputClasses`), in their order. It
goes through each value pool and each class once. For the inputs of each of them
(`SearchContext.stepInputs`), it makes the step of one input class (`SearchContext.freeInputStep`)
on the proposal that it kept from the steps before, starting with the unswept proposal. The value of
the procedure is the proposal with free inputs. The procedure has no error: when there is no new
candidate of a step for which the test returns a balance, the wallet keeps the proposal that it had.

The module holds these theorems, for every unswept proposal and every test:

* the facts of the procedure (`SearchContext.FreeInputsFold`, `SearchContext.addInputsBy_fold`): the
  proposal has the change mode and the mode fee of the unswept proposal
  (`SearchContext.KeepsModeAndFee`); the notes of each value pool are the notes of the result
  followed by first notes of the list of the free inputs of that value pool; the transparent inputs
  are those of the result followed by first uneconomic outputs of each class, in the order of the
  classes; and the proposal is the unswept proposal, or has other inputs than the result, and the
  test returns its balance. The facts hold after a step
  (`SearchContext.FreeInputsFold.freeInputStep`) for inputs whose first ones extend the inputs of
  the result (`SearchContext.TrialsExtend`), such as the dust notes of a value pool or the
  uneconomic outputs of a class that the wallet has not gone through
  (`SearchContext.FreeInputsFold.trialsExtend_notes`,
  `SearchContext.FreeInputsFold.trialsExtend_outputs`);
* each new candidate of a step, with a count from 1 to the greatest number of further spends, has
  the mode fee of the unswept proposal (`SearchContext.KeepsModeAndFee.modeFee_trial`);
* the proposal with further inputs is the unswept proposal, or has more notes than the result in
  some value pool or more transparent inputs than the result (`SearchContext.addInputsBy_eq_or_lt`).

For a payment, the module holds these theorems too:

* the facts of the free inputs of every proposal that the wallet keeps
  (`SearchContext.FreeInputsKept`, `SearchContext.FreeInputsFold.kept`): the change mode and the
  mode fee are those of the unswept proposal, and the transaction pays at most the fee of the
  unswept proposal;
* a kept proposal is the unswept proposal, or passes the tests of a candidate with further inputs
  (`SearchContext.FreeInputsFold.unswept_or_testedProposal`);
* the two theorems on the procedure, for the proposal with free inputs of a payment
  (`SearchContext.addFreeInputs_fold`, `SearchContext.addFreeInputs_eq_or_lt`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The procedure -/

/-- The proposal after the steps of the procedure, for any test of a new candidate. The argument
`sc` is the fixed context, `lists` is the note lists of the search, `test` is the test, `a` and
`notes` are the attempt and the notes of the result, and `m` and `b` are the change mode and the
balance of the unswept proposal. Write `F` for the mode fee of `m` for the spend counts of
`Candidate.ofNotes notes a.outputs`, in the rule context of `a`. The wallet starts with the unswept
proposal: the attempt `a`, the notes `notes`, the change mode `m` and the balance `b`. It makes the
step `sc.freeInputStep test a m F` for the inputs `sc.stepInputs lists a m`, in order. -/
def addInputsBy (sc : SearchContext) (lists : SearchLists) (test : CandidateTest) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) : Proposal :=
  (sc.stepInputs lists a m).foldl
    (sc.freeInputStep test a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts))
    { attempt := a, notes := notes, changeMode := m, balance := b }

/-- The proposal with free inputs of a payment. The argument `sc` is the fixed context, `lists` is
the note lists of the search, `splits?` is the optional lists with splits, `a` and `notes` are the
attempt and the notes of the result, and `m` and `b` are the change mode and the balance of the
unswept proposal. The result is `sc.addInputsBy lists test a notes m b` for the test
`sc.freeInputBalance? splits? a m b.feePaid`. The bound on the fee is the fee of the unswept
proposal for every step, also after the wallet has kept a candidate that pays less. -/
def addFreeInputs (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) : Proposal :=
  sc.addInputsBy lists (sc.freeInputBalance? splits? a m b.feePaid) a notes m b

/-! ## The facts of a proposal in the procedure -/

/-- A proposal with the change mode and the mode fee of the unswept proposal. The argument `sc` is
the fixed context, `a` and `notes` are the attempt and the notes of the result, `m` is the change
mode of the unswept proposal, and `P` is the proposal. The structure holds two facts: the change
mode of `P` is `m`; and the mode fee of `m` for the spend counts of the candidate of `P` is the mode
fee of `m` for the spend counts of `Candidate.ofNotes notes a.outputs`, in the rule context of `a`.
-/
structure KeepsModeAndFee (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (P : Proposal) : Prop where
  /-- The change mode is the change mode of the unswept proposal. -/
  changeMode_eq : P.changeMode = m
  /-- The mode fee is the mode fee of the unswept proposal. -/
  modeFee_eq : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts =
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts

/-- The facts of a proposal in the procedure. The argument `sc` is the fixed context, `lists` is the
note lists of the search, `test` is the test of a new candidate, `a` and `notes` are the attempt and
the notes of the result, `m` and `b` are the change mode and the balance of the unswept proposal,
`classes` is the transparent input classes that the wallet has gone through, in order, and `P` is
the kept proposal. The structure holds these facts:

* `P` has the change mode and the mode fee of the unswept proposal
  (`SearchContext.KeepsModeAndFee`);
* the notes of each value pool are the notes of the result followed by first notes of the list of
  the free inputs of that value pool;
* the transparent inputs are those that every candidate of `a` spends, followed by first uneconomic
  outputs of each class of `classes`, in order;
* `P` is the unswept proposal, or `P` has other inputs than the result (`Proposal.SameInputs`), its
  attempt is that of a proposal with further inputs (`Attempt.withSources`), and `test` returns the
  balance of `P` for its inputs. -/
structure FreeInputsFold (sc : SearchContext) (lists : SearchLists)
    (test : CandidateTest) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance)
    (classes : List TransparentClass) (P : Proposal) : Prop
    extends sc.KeepsModeAndFee a notes m P where
  /-- The notes are the notes of the result followed by first notes of the lists of free inputs. -/
  extendsNotes : P.ExtendsNotes notes (sc.freeNoteLists lists a m)
  /-- The transparent inputs are those of the result followed by first uneconomic outputs of each
  class. -/
  extendsOutputs : P.ExtendsOutputs a.outputs classes (sc.uneconomicOutputsIn lists a)
  /-- The unswept proposal, or a proposal with other inputs whose balance the test returns. -/
  unswept_or_tested : P = { attempt := a, notes := notes, changeMode := m, balance := b } ∨
    (¬ P.SameInputs a notes ∧
      P.attempt = a.withSources P.candidate.sources P.attempt.outputs ∧
      test P.notes P.attempt.outputs = some P.balance)

variable {sc : SearchContext} {lists : SearchLists} {test : CandidateTest} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-- The unswept proposal has the facts of a proposal in the procedure, before the wallet goes
through a transparent input class. -/
theorem freeInputsFold_init (sc : SearchContext) (lists : SearchLists)
    (test : CandidateTest) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists test a notes m b []
      { attempt := a, notes := notes, changeMode := m, balance := b } where
  changeMode_eq := rfl
  modeFee_eq := rfl
  extendsNotes := fun _ => ⟨0, by rw [List.take_zero, List.append_nil]⟩
  extendsOutputs := Proposal.extendsOutputs_of_eq rfl _ _
  unswept_or_tested := Or.inl rfl

/-- The mode fee of the new candidates of a step.

Hypotheses: `P` has the change mode and the mode fee of the unswept proposal; every transparent
output of the inputs `s` has the class of `s`; and `j` is a count from 1 to the greatest number of
further spends (`SearchContext.freeCount`).

Conclusion: `j` is at most the number of the inputs `s`, and the mode fee of `m` for the spend
counts of the new candidate with the first `j` of them is the mode fee of the unswept proposal. -/
theorem KeepsModeAndFee.modeFee_trial {P : Proposal} (hk : sc.KeepsModeAndFee a notes m P)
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
the inputs, and every proposal `Q` with the notes and the transparent inputs of `P` and the first
`j` inputs of `s`. The notes of `Q` in each value pool are the notes of the result followed by first
notes of the list of the free inputs of that value pool. The transparent inputs of `Q` are those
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
    (hk : sc.FreeInputsFold lists test a notes m b classes P) {p : Pool}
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

/-- One more class. Let the transparent inputs of `P` be those that every candidate of `a` spends,
followed by first uneconomic outputs of each class of `classes`, let the class `t` not be in
`classes`, and let the transparent inputs of `Q` be those of `P` followed by the first `i`
uneconomic outputs of `t`. Then the transparent inputs of `Q` are those that every candidate of `a`
spends, followed by first uneconomic outputs of each class of `classes ++ [t]`. -/
theorem extendsOutputs_append {P Q : Proposal} {classes : List TransparentClass}
    (h : P.ExtendsOutputs a.outputs classes (sc.uneconomicOutputsIn lists a)) {t : TransparentClass}
    (ht : t ∉ classes) {i : Nat}
    (hQ : Q.attempt.outputs = P.attempt.outputs ++ (sc.uneconomicOutputsIn lists a t).take i) :
    Q.ExtendsOutputs a.outputs (classes ++ [t]) (sc.uneconomicOutputsIn lists a) := by
  obtain ⟨j, hj⟩ := h
  refine ⟨Fun.update j t i, ?_⟩
  have hclasses : classes.flatMap (fun u => (sc.uneconomicOutputsIn lists a u).take (j u)) =
      classes.flatMap fun u =>
        (sc.uneconomicOutputsIn lists a u).take (Fun.update j t i u) := by
    rw [List.flatMap_def, List.flatMap_def]
    exact congrArg List.flatten (List.map_congr_left fun u hu => by
      rw [Fun.update_of_ne fun hut : u = t => ht (hut ▸ hu)])
  rw [hQ, hj, List.flatMap_append, List.flatMap_singleton, hclasses, List.append_assoc]
  rw [Fun.update_self]

/-- The first uneconomic outputs of a class extend the inputs of the result. Let `P` have the facts
of a proposal in the procedure for `classes`, and let the class `t` not be in `classes`. Then
`SearchContext.TrialsExtend` holds for the uneconomic outputs of `t` and the classes
`classes ++ [t]`. -/
theorem FreeInputsFold.trialsExtend_outputs {P : Proposal} {classes : List TransparentClass}
    (hk : sc.FreeInputsFold lists test a notes m b classes P) {t : TransparentClass}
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
transparent inputs of `P` also be those that every candidate of `a` spends, followed by first
uneconomic outputs of each class of `classes'`. This is the third fact for `P` when the wallet keeps
no candidate of the step: `classes'` can have one more class than `classes`, with no output of it in
`P`. Then the proposal after the step of `s` has the facts for `classes'`. -/
theorem FreeInputsFold.freeInputStep {P : Proposal} {classes classes' : List TransparentClass}
    (hk : sc.FreeInputsFold lists test a notes m b classes P) {s : ClassInputs} (hs : s.OfClass)
    (houtputs : P.ExtendsOutputs a.outputs classes' (sc.uneconomicOutputsIn lists a))
    (htrial : sc.TrialsExtend lists a notes m classes' P s) :
    sc.FreeInputsFold lists test a notes m b classes'
      (sc.freeInputStep test a m
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts) P s) := by
  cases hkept : sc.keptSearch test a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts) P s with
  | none =>
    rw [freeInputStep_of_none hkept]
    exact { hk with extendsOutputs := houtputs }
  | some r =>
    obtain ⟨j, b'⟩ := r
    obtain ⟨hj1, hjk, htest, _⟩ := (keptSearch_eq_some_iff ..).mp hkept
    rw [freeInputStep_of_some hkept]
    obtain ⟨hjn, hmodeFee⟩ := hk.toKeepsModeAndFee.modeFee_trial hs hj1 hjk
    obtain ⟨hnotes, houtputs', hne⟩ := htrial j hj1 hjn
      (Proposal.withNotes a ((s.take j).addNotes P.notes) m b'
        ((s.take j).addOutputs P.attempt.outputs)) rfl rfl
    exact
      { changeMode_eq := rfl
        modeFee_eq := hmodeFee
        extendsNotes := hnotes
        extendsOutputs := houtputs'
        unswept_or_tested := Or.inr ⟨hne, rfl, htest⟩ }

/-- The facts of a proposal in the procedure hold after the steps of a list of value pools. Let the
list `ps` have no duplicates, let the wallet look for free inputs in every value pool of `ps`, let
`P` have the facts, and let `P` have the notes of the result in every value pool of `ps`. Then the
proposal after the steps of the dust notes of `ps` in order has the facts, for the same classes. -/
theorem freeInputsFold_notes {classes : List TransparentClass} :
    ∀ (ps : List Pool) (P : Proposal), ps.Nodup →
      (∀ x ∈ ps, sc.searchesFreeNotes a m x = true) → (∀ x ∈ ps, P.notes x = notes x) →
      sc.FreeInputsFold lists test a notes m b classes P →
      sc.FreeInputsFold lists test a notes m b classes
        ((ps.map fun x => ClassInputs.notes x (sc.dustIn lists a x)).foldl
          (sc.freeInputStep test a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)) P)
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
      sc.FreeInputsFold lists test a notes m b classes P →
      sc.FreeInputsFold lists test a notes m b (classes ++ ts)
        ((ts.map fun t => ClassInputs.outputs t (sc.uneconomicOutputsIn lists a t)).foldl
          (sc.freeInputStep test a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)) P)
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

/-- The proposal after the steps of the procedure has the facts of a proposal in the procedure, for
the classes `sc.freeOutputClasses a m`. -/
theorem addInputsBy_fold (sc : SearchContext) (lists : SearchLists)
    (test : CandidateTest) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists test a notes m b (sc.freeOutputClasses a m)
      (sc.addInputsBy lists test a notes m b) := by
  unfold addInputsBy stepInputs
  rw [List.foldl_append]
  exact freeInputsFold_outputs _ [] _ (sc.freeOutputClasses_nodup a m)
    (freeInputsFold_notes _ _ (Pool.all_nodup.filter _) (fun _ hx => (List.mem_filter.mp hx).2)
      (fun _ _ => rfl) (freeInputsFold_init sc lists test a notes m b))

/-- The proposal after the steps of the procedure is the unswept proposal, or it has more notes than
the result in some value pool, or it has more transparent inputs than the result. -/
theorem addInputsBy_eq_or_lt (sc : SearchContext) (lists : SearchLists)
    (test : CandidateTest) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.addInputsBy lists test a notes m b =
        { attempt := a, notes := notes, changeMode := m, balance := b } ∨
      (∃ x, (notes x).length < ((sc.addInputsBy lists test a notes m b).notes x).length) ∨
      a.outputs.length < (sc.addInputsBy lists test a notes m b).attempt.outputs.length := by
  have hk := sc.addInputsBy_fold lists test a notes m b
  rcases hk.unswept_or_tested with heq | ⟨hne, _⟩
  · exact Or.inl heq
  · refine Or.inr (Decidable.byContradiction fun hnone => hne ⟨funext fun x => ?_, ?_⟩)
    · obtain ⟨j, hx⟩ := hk.extendsNotes x
      have hle : ¬ (notes x).length <
          ((sc.addInputsBy lists test a notes m b).notes x).length :=
        fun h => hnone (Or.inl ⟨x, h⟩)
      have hlen := congrArg List.length hx
      rw [List.length_append] at hlen
      have htake : (sc.freeNoteLists lists a m x).take j = [] :=
        List.eq_nil_of_length_eq_zero (by omega)
      rw [hx, htake, List.append_nil]
    · exact (hk.extendsOutputs.outputs_prefix.eq_of_length_le
        (Nat.le_of_not_lt fun h => hnone (Or.inr h))).symm

/-! ## The free inputs of a payment -/

/-- The facts of the free inputs of a proposal that the wallet keeps. The argument `sc` is the fixed
context, `a` and `notes` are the attempt and the notes of the result, `m` and `b` are the change
mode and the balance of the unswept proposal, and `P` is the kept proposal. The structure holds
these facts: `P` has the change mode and the mode fee of the unswept proposal
(`SearchContext.KeepsModeAndFee`), and the transaction of `P` pays at most the fee of `b`
(`TransactionBalance.PaysAtMost`). -/
structure FreeInputsKept (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) (P : Proposal) : Prop
    extends sc.KeepsModeAndFee a notes m P where
  /-- The transaction pays at most the fee of the unswept proposal. -/
  paysAtMost : P.balance.PaysAtMost b.feePaid.val

/-- The facts of the free inputs hold for every proposal in the procedure for a payment: a balance
that the test returns pays at most the fee of the unswept proposal. -/
theorem FreeInputsFold.kept {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)}
    {classes : List TransparentClass} {P : Proposal}
    (hk : sc.FreeInputsFold lists (sc.freeInputBalance? splits? a m b.feePaid) a notes m b
      classes P) : sc.FreeInputsKept a notes m b P where
  toKeepsModeAndFee := hk.toKeepsModeAndFee
  paysAtMost := by
    rcases hk.unswept_or_tested with heq | ⟨_, _, ht⟩
    · rw [heq]
      exact Nat.le_refl _
    · exact ((freeInputBalance?_eq_some_iff ..).mp ht).2

/-- A proposal in the procedure for a payment is the unswept proposal, or has other inputs than the
result (`Proposal.SameInputs`) and passes the tests of a candidate with further inputs
(`SearchContext.TestedProposal`). -/
theorem FreeInputsFold.unswept_or_testedProposal
    {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)}
    {classes : List TransparentClass} {P : Proposal}
    (hk : sc.FreeInputsFold lists (sc.freeInputBalance? splits? a m b.feePaid) a notes m b
      classes P) : P = { attempt := a, notes := notes, changeMode := m, balance := b } ∨
    (¬ P.SameInputs a notes ∧ sc.TestedProposal splits? a P) :=
  hk.unswept_or_tested.imp_right fun ⟨hne, hattempt, ht⟩ => ⟨hne,
    { attempt_eq := hattempt
      outputs_prefix := hk.extendsOutputs.outputs_prefix
      tests := hk.changeMode_eq.symm ▸ ((freeInputBalance?_eq_some_iff ..).mp ht).1 }⟩

/-- The proposal with free inputs of a payment has the facts of a proposal in the procedure, for the
test of a payment and the classes `sc.freeOutputClasses a m`. -/
theorem addFreeInputs_fold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists (sc.freeInputBalance? splits? a m b.feePaid) a notes m b
      (sc.freeOutputClasses a m) (sc.addFreeInputs lists splits? a notes m b) :=
  sc.addInputsBy_fold lists _ a notes m b

/-- The proposal with free inputs of a payment is the unswept proposal, or it has more notes than
the result in some value pool, or it has more transparent inputs than the result. -/
theorem addFreeInputs_eq_or_lt (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.addFreeInputs lists splits? a notes m b =
        { attempt := a, notes := notes, changeMode := m, balance := b } ∨
      (∃ x, (notes x).length < ((sc.addFreeInputs lists splits? a notes m b).notes x).length) ∨
      a.outputs.length < (sc.addFreeInputs lists splits? a notes m b).attempt.outputs.length :=
  sc.addInputsBy_eq_or_lt lists _ a notes m b

end SearchContext

end InputSelection
