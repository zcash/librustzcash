import InputSelection.Proposal

/-!
# A proposal with further inputs

After the search has a result, the wallet can add further inputs to the candidate of the result:
free inputs (module `FreeInputStep`), which are notes and transparent outputs, or the notes of a
sweep. This module defines the proposal of a candidate with further inputs. The further inputs of a
candidate are its further notes and its further transparent inputs. The tests that the wallet
applies to such a candidate are in the module `FurtherTests`.

* the proposal of a candidate with further inputs (`Proposal.withNotes`; the structure `Proposal` is
  in the module `Proposal`), whose attempt is the attempt of a proposal with further inputs
  (`Attempt.withSources`): the source value pools and the transparent inputs of the candidate, the
  lock classes of the result, and the kind `general` when the source value pools or the transparent
  inputs are not those of the result. Both functions have the transparent inputs of the candidate as
  an argument. The default is the transparent outputs that every candidate of the attempt of the
  result spends, for a candidate with further notes alone;
* the notes of each value pool with further notes in one value pool (`Note.appendIn`), and a
  proposal whose notes are the notes of the result followed, in each value pool, by the first notes
  of a given list (`Proposal.ExtendsNotes`). A proposal extends the transparent inputs of the result
  when its transparent inputs are those of the result followed, for each class of a list, by first
  outputs of a given list (`Proposal.ExtendsOutputs`);
* the further notes of a proposal in one value pool (`Proposal.furtherNotes`), its further
  transparent inputs (`Proposal.furtherOutputs`), and a proposal without a further input
  (`Proposal.SameInputs`).

The module holds these theorems:

* the further notes of a proposal in a value pool are `e` when its notes there are the notes of the
  result followed by `e` (`Proposal.furtherNotes_eq_of_append`);
* when the transparent inputs of the result come first, the proposal spends them, followed by its
  further ones (`Proposal.outputs_eq_append`). They come first when the proposal extends them
  (`Proposal.ExtendsOutputs.outputs_prefix`), as every proposal with these outputs alone does
  (`Proposal.extendsOutputs_of_eq`);
* the attempt with the source value pools and the transparent inputs of the result is the attempt of
  the result (`Attempt.withSources_self`), and with other source value pools or other transparent
  inputs the kind is `general` (`Attempt.kind_withSources_of_ne`,
  `Attempt.kind_withSources_of_outputs_ne`). With further transparent inputs, each fact of the
  source summary about the transparent source classes holds when it holds for the attempt of the
  result or because of a further output (`Attempt.sourceSummary_withSources_append`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The attempt of a proposal with further inputs -/

namespace Attempt

/-- The attempt of a proposal with further inputs. The argument `a` is the attempt of the result,
`U` is the set of the source value pools of the proposal, and `outputs` is the transparent outputs
that the proposal spends, by default those that every candidate of `a` spends. The result has the
source value pools `U`, the lock classes of `a` and the transparent inputs `outputs`. Its kind is
the kind of `a` when `U = a.sources` and `outputs = a.outputs`, and `general` otherwise. So a first
transparent input in the proposal of a result of the kind `paymentPool` gives the kind `general`,
also when the source value pools are those of the result. -/
def withSources (a : Attempt) (U : PoolSet) (outputs : List SpendableOutput := a.outputs) :
    Attempt :=
  { sources := U, locks := a.locks
    kind := if U = a.sources ∧ outputs = a.outputs then a.kind else .general
    outputs := outputs }

/-- The attempt with the source value pools and the transparent inputs of `a` is `a`. -/
theorem withSources_self (a : Attempt) : a.withSources a.sources = a := by
  apply Attempt.ext
  · rfl
  · rfl
  · exact ite_eq_left ⟨rfl, rfl⟩
  · rfl

/-- The attempt with a set of source value pools other than that of `a` has the kind `general`. -/
theorem kind_withSources_of_ne {a : Attempt} {U : PoolSet} (h : U ≠ a.sources)
    (outputs : List SpendableOutput) : (a.withSources U outputs).kind = .general :=
  ite_eq_right fun ⟨hU, _⟩ => h hU

/-- The attempt with transparent inputs other than those of `a` has the kind `general`, for every
set `U` of source value pools. -/
theorem kind_withSources_of_outputs_ne {a : Attempt} {outputs : List SpendableOutput}
    (h : outputs ≠ a.outputs) (U : PoolSet) : (a.withSources U outputs).kind = .general :=
  ite_eq_right fun ⟨_, houtputs⟩ => h houtputs

/-- The source summary of the attempt with further transparent inputs. The outputs are those that
every candidate of `a` spends, followed by `further`. The result has a transparent source class
exactly when `a` has one or `further` is not empty. It has a source class with coinbase outputs
exactly when `a` has one or some output of `further` is in such a class, and the same holds for a
source class with post-quantum outputs. -/
theorem sourceSummary_withSources_append (a : Attempt) (U : PoolSet)
    (further : List SpendableOutput) :
    (a.withSources U (a.outputs ++ further)).sourceSummary =
      { pools := U
        transparent := a.sourceSummary.transparent || !further.isEmpty
        coinbase := a.sourceSummary.coinbase ||
          further.any fun o => (InputClass.transparent o.cls).isCoinbase
        postQuantum := a.sourceSummary.postQuantum ||
          further.any fun o => (InputClass.transparent o.cls).isPostQuantum } := by
  have htransparent : (!(a.outputs ++ further).isEmpty) =
      (!a.outputs.isEmpty || !further.isEmpty) := by
    cases a.outputs <;> rfl
  show SourceSummary.mk _ _ _ _ = _
  rw [SourceSummary.mk.injEq]
  exact ⟨rfl, htransparent, List.any_append, List.any_append⟩

/-- The attempt with the source value pools `U` has the source value pools `U`. -/
theorem sources_withSources (a : Attempt) (U : PoolSet) (outputs : List SpendableOutput) :
    (a.withSources U outputs).sources = U :=
  rfl

end Attempt

/-! ## Notes added in one value pool -/

/-- The notes of each value pool with further notes in one value pool. The argument `notes` holds
the notes of each value pool, `x` is the value pool, and `extra` is the further notes. The result is
`notes x ++ extra` in `x`, and `notes y` in every other value pool `y`. -/
def Note.appendIn (notes : Pool → List Note) (x : Pool) (extra : List Note) : Pool → List Note :=
  Fun.update notes x (notes x ++ extra)

/-- In the value pool `x`, the notes are `notes x ++ extra`. -/
theorem Note.appendIn_self (notes : Pool → List Note) (x : Pool) (extra : List Note) :
    Note.appendIn notes x extra x = notes x ++ extra :=
  Fun.update_self _ _ _

/-- In every value pool `y` other than `x`, the notes are `notes y`. -/
theorem Note.appendIn_of_ne {y x : Pool} (hy : y ≠ x) (notes : Pool → List Note)
    (extra : List Note) : Note.appendIn notes x extra y = notes y :=
  Fun.update_of_ne hy _ _

/-- With no further note, the notes are `notes`. -/
theorem Note.appendIn_nil (notes : Pool → List Note) (x : Pool) :
    Note.appendIn notes x [] = notes := by
  rw [Note.appendIn, List.append_nil, Fun.update_eq_self]

/-- The note counts of `notes` with further notes `extra` in `x` are those of `notes`, with
`extra.length` more notes in `x`. -/
theorem NoteCounts.ofNotes_appendIn (notes : Pool → List Note) (x : Pool) (extra : List Note) :
    NoteCounts.ofNotes (Note.appendIn notes x extra) =
      Fun.update (NoteCounts.ofNotes notes) x (NoteCounts.ofNotes notes x + extra.length) := by
  funext y
  show (Note.appendIn notes x extra y).length = _
  by_cases hy : y = x
  · rw [hy, Fun.update_self, Note.appendIn_self, List.length_append]
    rfl
  · rw [Fun.update_of_ne hy, Note.appendIn_of_ne hy]
    rfl

/-- Further notes in a value pool that already has a note. If `notes x` is not empty, the candidate
with the further notes `extra` in `x` has the source value pools of the candidate of `notes`. Both
candidates hold the transparent outputs `outputs`. -/
theorem Candidate.sources_ofNotes_appendIn {notes : Pool → List Note} {x : Pool}
    (hx : notes x ≠ []) (extra : List Note) (outputs : List SpendableOutput) :
    (Candidate.ofNotes (Note.appendIn notes x extra) outputs).sources =
      (Candidate.ofNotes notes outputs).sources := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff, Candidate.sources_eq_true_iff]
  change 0 < NoteCounts.ofNotes (Note.appendIn notes x extra) y ↔ 0 < NoteCounts.ofNotes notes y
  rw [NoteCounts.ofNotes_appendIn]
  have hpos : 0 < (notes x).length := List.length_pos_iff.mpr hx
  by_cases hy : y = x
  · rw [hy, Fun.update_self]
    show 0 < (notes x).length + extra.length ↔ 0 < (notes x).length
    omega
  · rw [Fun.update_of_ne hy]

/-- The attempt with further notes in a source value pool of the result. Let the candidate of
`notes` have the source value pools of `a`, and let `notes x` not be empty. Then the attempt of a
proposal with the further notes `extra` in `x` is `a`. -/
theorem Attempt.withSources_ofNotes_appendIn {a : Attempt} {notes : Pool → List Note} {x : Pool}
    (hsrc : (Candidate.ofNotes notes a.outputs).sources = a.sources) (hx : notes x ≠ [])
    (extra : List Note) :
    a.withSources (Candidate.ofNotes (Note.appendIn notes x extra) a.outputs).sources = a := by
  rw [Candidate.sources_ofNotes_appendIn hx extra _, hsrc]
  exact a.withSources_self

/-! ## Proposals -/

/-- The proposal of a candidate with further inputs. The argument `a` is the attempt of the result,
`notes` holds the notes of the candidate in each value pool, `m` is the change mode, `b` is the
balance, and `outputs` is the transparent inputs of the candidate, by default those that every
candidate of `a` spends. Write `c` for `Candidate.ofNotes notes outputs`. The result has the attempt
`a.withSources c.sources outputs`, the notes `notes`, the change mode `m` and the balance `b`. -/
def Proposal.withNotes (a : Attempt) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance) (outputs : List SpendableOutput := a.outputs) : Proposal :=
  { attempt := a.withSources (Candidate.ofNotes notes outputs).sources outputs
    notes := notes
    changeMode := m
    balance := b }

/-- The further notes of a proposal in one value pool. The argument `notes` holds the notes of the
result in each value pool, `P` is the proposal, and `x` is the value pool. The result is the notes
of `P.notes x` after its first `(notes x).length` notes. -/
def Proposal.furtherNotes (notes : Pool → List Note) (P : Proposal) (x : Pool) : List Note :=
  (P.notes x).drop (notes x).length

/-- When the notes of a proposal in a value pool are the notes of the result followed by `e`, the
further notes of the proposal there are `e`: if `P.notes x = notes x ++ e`, then
`P.furtherNotes notes x = e`. -/
theorem Proposal.furtherNotes_eq_of_append {notes : Pool → List Note} {P : Proposal} {x : Pool}
    {e : List Note} (h : P.notes x = notes x ++ e) : P.furtherNotes notes x = e := by
  rw [Proposal.furtherNotes, h, List.drop_left]

/-- A proposal extends the notes of the result by first notes of given lists. The argument `notes`
holds the notes of the result in each value pool, `extra` holds a list of notes for each value pool,
and `P` is the proposal. The proposition is that, for each value pool `x`, the notes of `P` in `x`
are `notes x` followed by the first `j` notes of `extra x`, for some `j`. -/
def Proposal.ExtendsNotes (notes extra : Pool → List Note) (P : Proposal) : Prop :=
  ∀ x, ∃ j, P.notes x = notes x ++ (extra x).take j

/-- The further transparent inputs of a proposal. The argument `a` is the attempt of the result, and
`P` is the proposal. The result is the transparent outputs that `P` spends after its first
`a.outputs.length` ones. -/
def Proposal.furtherOutputs (a : Attempt) (P : Proposal) : List SpendableOutput :=
  P.attempt.outputs.drop a.outputs.length

/-- When the transparent inputs of the result come first, a proposal spends them, followed by its
further ones: if `a.outputs <+: P.attempt.outputs`, then
`P.attempt.outputs = a.outputs ++ P.furtherOutputs a`. -/
theorem Proposal.outputs_eq_append {a : Attempt} {P : Proposal}
    (h : a.outputs <+: P.attempt.outputs) :
    P.attempt.outputs = a.outputs ++ P.furtherOutputs a := by
  obtain ⟨l, hl⟩ := h
  rw [Proposal.furtherOutputs, ← hl, List.drop_left]

/-- A proposal extends the transparent inputs of the result by first outputs of given lists. The
argument `outputs` is the transparent inputs of the result, `classes` is a list of transparent input
classes, `extra` holds a list of outputs for each class, and `P` is the proposal. The proposition is
that, for some counts `j t`, the transparent inputs of `P` are `outputs`, followed by the first
`j t` outputs of `extra t` for each class `t` of `classes`, in the order of `classes`. -/
def Proposal.ExtendsOutputs (outputs : List SpendableOutput) (classes : List TransparentClass)
    (extra : TransparentClass → List SpendableOutput) (P : Proposal) : Prop :=
  ∃ j : TransparentClass → Nat,
    P.attempt.outputs = outputs ++ classes.flatMap fun t => (extra t).take (j t)

/-- When a proposal extends the transparent inputs of the result, they are its first ones: if
`P.ExtendsOutputs outputs classes extra`, then `outputs <+: P.attempt.outputs`. -/
theorem Proposal.ExtendsOutputs.outputs_prefix {outputs : List SpendableOutput}
    {classes : List TransparentClass} {extra : TransparentClass → List SpendableOutput}
    {P : Proposal} (h : P.ExtendsOutputs outputs classes extra) :
    outputs <+: P.attempt.outputs := by
  obtain ⟨_, hj⟩ := h
  exact ⟨_, hj.symm⟩

/-- A proposal with the transparent inputs of the result alone extends them, for every list of
classes and all lists of outputs: with the count 0 for each class. -/
theorem Proposal.extendsOutputs_of_eq {outputs : List SpendableOutput} {P : Proposal}
    (h : P.attempt.outputs = outputs) (classes : List TransparentClass)
    (extra : TransparentClass → List SpendableOutput) : P.ExtendsOutputs outputs classes extra := by
  refine ⟨fun _ => 0, ?_⟩
  have hnil : classes.flatMap (fun t => (extra t).take 0) = [] :=
    List.flatMap_eq_nil_iff.mpr fun _ _ => List.take_zero
  rw [h, hnil, List.append_nil]

/-- A proposal spends the inputs of the result and no other input. The argument `a` is the attempt
of the result, `notes` holds the notes of the result in each value pool, and `P` is the proposal.
The proposition is that the notes of `P` are `notes`, and that `P` spends the transparent outputs
that every candidate of `a` spends. -/
def Proposal.SameInputs (a : Attempt) (notes : Pool → List Note) (P : Proposal) : Prop :=
  P.notes = notes ∧ P.attempt.outputs = a.outputs

/-- `Proposal.SameInputs` is decidable. -/
instance (a : Attempt) (notes : Pool → List Note) (P : Proposal) :
    Decidable (P.SameInputs a notes) :=
  inferInstanceAs (Decidable (P.notes = notes ∧ P.attempt.outputs = a.outputs))

end InputSelection
