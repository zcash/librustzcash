import InputSelection.FreeInputStep

/-!
# The free inputs of a proposal

This module defines the procedure by which the wallet adds free inputs to the unswept proposal of a
result (`SearchContext.addFreeInputs`). The wallet goes through the value pools in which it looks
for free inputs (`SearchContext.searchesFreeInputs`), in the pool order. For each of them, it makes
the step of one value pool (`SearchContext.freeInputStep`) on the proposal that it kept from the
value pools before it, starting with the unswept proposal. The value of the procedure is the
proposal with free inputs. The procedure has no error: when no new candidate of a value pool passes
the tests, the wallet keeps the proposal that it had.

The module holds these theorems, for every unswept proposal:

* the facts of the free inputs of every proposal that the wallet keeps
  (`SearchContext.FreeInputsKept`): its change mode is the change mode `m` of the unswept proposal,
  the mode fee of `m` for its spend counts is the mode fee of the unswept proposal, and its
  transaction pays at most the fee of the unswept proposal;
* with them, the facts of the procedure (`SearchContext.FreeInputsFold`,
  `SearchContext.addFreeInputs_fold`): the notes of each value pool are the notes of the result
  followed by first notes of the list of the free inputs of that value pool, and the proposal is the
  unswept proposal, or has other notes than the result, spends the same transparent outputs and
  passes the tests of a candidate with further inputs; in the step of a value pool, the notes of
  each count from 1 to `k` extend the notes of the result, differ from them and have the mode fee of
  the unswept proposal (`SearchContext.FreeInputsFold.trial`);
* the proposal with free inputs is the unswept proposal or has more notes than the result in some
  value pool (`SearchContext.addFreeInputs_eq_or_lt`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The procedure over the value pools -/

/-- The proposal with free inputs. The argument `sc` is the fixed context, `lists` is the note lists
of the search, `splits?` is the optional lists with splits, `a` and `notes` are the attempt and the
notes of the result, and `m` and `b` are the change mode and the balance of the unswept proposal.
Write `F` for the mode fee of `m` for the spend counts of `Candidate.ofNotes notes a.outputs`, in
the rule context of `a`. The wallet starts with the unswept proposal: the attempt `a`, the notes
`notes`, the change mode `m` and the balance `b`. It makes the step
`sc.freeInputStep lists splits? a m F b.feePaid` for each value pool in which it looks for free
inputs, in the pool order. The bound on the fee is the fee of the unswept proposal for every step,
also after the wallet has kept a candidate that pays less. -/
def addFreeInputs (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) : Proposal :=
  (Pool.all.filter (sc.searchesFreeInputs a m)).foldl
    (sc.freeInputStep lists splits? a m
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

/-- The notes of a count in the step of a value pool. Let `P` have the facts of a proposal in the
procedure and the notes of the result in the value pool `p`, and let `j` be a count from 1 to `k`.
Write `notes'` for the notes of `P` with the first `j` notes of the list of the free inputs of `p`
after the notes of `p`. Then `notes'` are the notes of the result followed by first notes of the
lists of free inputs, for every proposal with the notes `notes'`; `notes'` are not the notes of the
result; and the mode fee of `m` for the spend counts of the candidate of `notes'` is the mode fee of
the unswept proposal. -/
theorem FreeInputsFold.trial {P : Proposal} (hk : sc.FreeInputsFold lists splits? a notes m b P)
    {p : Pool} (hfresh : P.notes p = notes p) {j : Nat} (hj1 : 1 ≤ j)
    (hjk : j ≤ sc.freeCount a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
      (NoteCounts.ofNotes P.notes) p (sc.freeInputLists lists a m p).length) :
    (∀ Q : Proposal, Q.notes = Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j) →
      Q.ExtendsNotes notes (sc.freeInputLists lists a m)) ∧
    Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j) ≠ notes ∧
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes (Note.appendIn P.notes p
          ((sc.freeInputLists lists a m p).take j)) a.outputs).counts =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts := by
  have hkn := sc.freeCount_le a m
    (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts)
    (NoteCounts.ofNotes P.notes) p (sc.freeInputLists lists a m p).length
  have hjn : j ≤ (sc.freeInputLists lists a m p).length := by omega
  have hlen : ((sc.freeInputLists lists a m p).take j).length = j := List.length_take_of_le hjn
  refine ⟨fun Q hQ x => ?_, fun heq => ?_, ?_⟩
  · rw [hQ]
    by_cases hx : x = p
    · rw [hx, Note.appendIn_self, hfresh]
      exact ⟨j, rfl⟩
    · rw [Note.appendIn_of_ne hx]
      exact hk.extendsNotes x
  · have hlen' := congrArg List.length (congrFun heq p)
    rw [Note.appendIn_self, hfresh, List.length_append, hlen] at hlen'
    omega
  · have hkF := sameModeFee_freeCount_of_pos (Nat.lt_of_lt_of_le hj1 hjk)
    obtain ⟨_, hFle⟩ := (sc.sameModeFee_eq_true_iff ..).mp hkF
    have hfee := hk.kept.modeFee_eq
    rw [Proposal.candidate, hk.outputs_eq] at hfee
    have h0 := (sc.sameModeFee_zero_iff a m _ (NoteCounts.ofNotes P.notes) p).mpr ⟨hfee, hFle⟩
    obtain ⟨hfeeEq, _⟩ := (sc.sameModeFee_eq_true_iff ..).mp
      ((sameModeFee_iff_le_freeCount h0 hjn).mpr hjk)
    change sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (InputClass.ofParts
        (NoteCounts.ofNotes (Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j)))
        (SpendableOutput.countIn a.outputs)) = _
    rw [NoteCounts.ofNotes_appendIn, hlen]
    exact hfeeEq

/-- The facts of a proposal in the procedure hold after the step of a value pool. Let `P` have the
facts, and let `P` have the notes of the result in the value pool `p`. Then the proposal after the
step of `p` has the facts. -/
theorem FreeInputsFold.freeInputStep {P : Proposal}
    (hk : sc.FreeInputsFold lists splits? a notes m b P) {p : Pool}
    (hfresh : P.notes p = notes p) :
    sc.FreeInputsFold lists splits? a notes m b
      (sc.freeInputStep lists splits? a m
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts)
        b.feePaid P p) := by
  cases hs : sc.keptSearch lists splits? a m
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
      b.feePaid P p with
  | none =>
    rw [freeInputStep_of_none hs]
    exact hk
  | some r =>
    obtain ⟨j, b'⟩ := r
    obtain ⟨hj1, hjk, ⟨htests, hfee⟩, _⟩ :=
      (keptSearch_eq_some_iff _ _ _ _ _ _ _ _ _ j b').mp hs
    rw [freeInputStep_of_some hs]
    obtain ⟨hext, hnotes, hmodeFee⟩ := hk.trial hfresh hj1 hjk
    exact
      { kept := { changeMode_eq := rfl, modeFee_eq := hmodeFee, paysAtMost := hfee }
        extendsNotes := hext _ rfl
        unswept_or_tested := Or.inr ⟨fun hsame => hnotes hsame.1,
          { attempt_eq := rfl, tests := htests }⟩ }

/-- The facts of a proposal in the procedure hold after the steps of a list of value pools. Let the
list `ps` have no duplicates, let `P` have the facts, and let `P` have the notes of the result in
every value pool of `ps`. Then the proposal after the steps of `ps` in order has the facts. -/
theorem freeInputsFold_foldl :
    ∀ (ps : List Pool) (P : Proposal), ps.Nodup → (∀ x ∈ ps, P.notes x = notes x) →
      sc.FreeInputsFold lists splits? a notes m b P →
      sc.FreeInputsFold lists splits? a notes m b
        (ps.foldl
          (sc.freeInputStep lists splits? a m
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts)
            b.feePaid) P)
  | [], _, _, _, hk => hk
  | p :: rest, P, hnd, hfresh, hk => by
    rw [List.foldl_cons]
    obtain ⟨hnot, hnd'⟩ := List.nodup_cons.mp hnd
    refine freeInputsFold_foldl rest _ hnd' (fun x hx => ?_)
      (hk.freeInputStep (hfresh p List.mem_cons_self))
    have hxp : x ≠ p := fun h => hnot (h ▸ hx)
    rw [freeInputStep_notes_of_ne hxp]
    exact hfresh x (List.mem_cons_of_mem p hx)

/-- The proposal with free inputs has the facts of a proposal in the procedure. -/
theorem addFreeInputs_fold (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) :
    sc.FreeInputsFold lists splits? a notes m b (sc.addFreeInputs lists splits? a notes m b) :=
  freeInputsFold_foldl _ _ (Pool.all_nodup.filter _) (fun _ _ => rfl)
    (freeInputsFold_init sc lists splits? a notes m b)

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
