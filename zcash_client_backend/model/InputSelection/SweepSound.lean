import InputSelection.SweepStep
import InputSelection.FurtherSound

/-!
# The notes and the soundness of a proposal of a sweep

This module holds the facts of the proposal of a sweep (`SearchContext.sweep`), when the wallet
starts from a sound unswept proposal of an attempt of the list whose source value pools include the
managed value pool. Write `x` for the managed value pool, and `e` for the further notes of the
proposal in `x` (`Proposal.furtherNotes`). The module defines the facts of the notes of a proposal
of a sweep (`SweepPlan.SweptNotes`).

The module holds these theorems:

* the attempt of the proposal of a sweep is the attempt of the result
  (`SearchContext.sweep_attempt`), and a new candidate that the wallet keeps passes the tests of a
  candidate with further inputs for its lists with splits
  (`SearchContext.testedProposal_of_sweepBalance?`);
* the notes (`SearchContext.sweep_sweptNotes`): every value pool other than `x` has the notes of the
  result; the notes of `x` are those of the result followed by `e`; `e` is empty or the first
  notes of a list of the plan; and the notes of `e` have distinct positions, have no position of a
  note of the result, are worth more than 0, and are spendable notes of the view of the sweep;
* soundness (`SearchContext.sweep_sound`): the proposal is a sound proposal with further inputs
  (`SearchContext.FurtherInputsSound`), with the lists with splits of the unswept proposal and of
  the further notes `e`, and with the further notes `e` in `x` and no further note elsewhere.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The notes of a proposal of a sweep -/

/-- The facts of the notes of a proposal of a sweep. The argument `plan` is the sweep plan, `v` is
the view of the wallet from which the policy reads the notes of the lists, `a` and `notes` are the
attempt and the notes of the result, and `P` is the proposal. Write `x` for the managed value pool
`plan.pool`, and `e` for the further notes `P.furtherNotes notes x`. The structure holds eight
facts:

* the attempt of `P` is `a`;
* every value pool other than `x` has the notes of the result;
* the notes of `P` in `x` are `notes x` followed by `e`;
* `e` is empty, or `e` is the first `j` notes of a list of `plan`, for a count `j` from 1 to the
  length of the list;
* the notes of `e` have distinct positions;
* no note of the result in `x` has the position of a note of `e`;
* every note of `e` is worth more than 0;
* every note of `e` is a spendable note of `x` in `v`, with a lock class of `a`. -/
structure SweepPlan.SweptNotes (plan : SweepPlan) (v : WalletView) (a : Attempt)
    (notes : Pool → List Note) (P : Proposal) : Prop where
  /-- The attempt of the proposal is the attempt of the result. -/
  attempt_eq : P.attempt = a
  /-- Every other value pool has the notes of the result. -/
  notes_of_ne : ∀ y, y ≠ plan.pool → P.notes y = notes y
  /-- The notes of the managed value pool are the notes of the result followed by the further
  notes. -/
  notes_eq_append : P.notes plan.pool = notes plan.pool ++ P.furtherNotes notes plan.pool
  /-- The further notes are empty or the first notes of a list of the plan. -/
  ofList : P.furtherNotes notes plan.pool = [] ∨
    ∃ l ∈ plan.lists, ∃ j, 1 ≤ j ∧ j ≤ l.length ∧ P.furtherNotes notes plan.pool = l.take j
  /-- The further notes have distinct positions. -/
  distinctPositions : Note.DistinctPositions (P.furtherNotes notes plan.pool)
  /-- No note of the result has the position of a further note. -/
  notInResult : ∀ note ∈ P.furtherNotes notes plan.pool,
    note.position ∉ (notes plan.pool).map Note.position
  /-- Every further note is worth more than 0. -/
  positive : ∀ note ∈ P.furtherNotes notes plan.pool, 0 < note.value
  /-- Every further note is a spendable note of the managed value pool, with a lock class of the
  attempt. -/
  spendable : ∀ note ∈ P.furtherNotes notes plan.pool,
    ∃ c ∈ a.locks.classes, note ∈ (v plan.pool).notes c

/-- The facts of the notes from the further notes. Let the lists of the plan satisfy
`SweepPlan.ListsValid`, let the attempt of `P` be `a`, let every value pool other than the managed
value pool have the notes of the result, and let the notes of `P` in the managed value pool be the
notes of the result followed by `e`, where `e` is empty or the first `j` notes of a list of the plan
for a count `j` from 1 to its length. Then `plan.SweptNotes v a notes P` holds. -/
theorem SweepPlan.SweptNotes.of_append {plan : SweepPlan} {v : WalletView} {a : Attempt}
    {notes : Pool → List Note} {P : Proposal} (hvalid : plan.ListsValid v a notes)
    (hatt : P.attempt = a) (hne : ∀ y, y ≠ plan.pool → P.notes y = notes y) {e : List Note}
    (hx : P.notes plan.pool = notes plan.pool ++ e)
    (he : e = [] ∨ ∃ l ∈ plan.lists, ∃ j, 1 ≤ j ∧ j ≤ l.length ∧ e = l.take j) :
    plan.SweptNotes v a notes P := by
  have hfurther : P.furtherNotes notes plan.pool = e := Proposal.furtherNotes_eq_of_append hx
  have hfacts : Note.DistinctPositions e ∧ ∀ note ∈ e,
      (∃ c ∈ a.locks.classes, note ∈ (v plan.pool).notes c) ∧ 0 < note.value ∧
        note.position ∉ (notes plan.pool).map Note.position := by
    rcases he with he | ⟨l, hl, j, _, _, he⟩
    · rw [he]
      exact ⟨List.nodup_nil, fun _ hmem => absurd hmem List.not_mem_nil⟩
    · rw [he]
      exact ⟨(hvalid.distinctPositions l hl).sublist (List.take_sublist j l),
        fun _ hmem => hvalid.of_mem_take hl hmem⟩
  obtain ⟨hd, hmem⟩ := hfacts
  rw [← hfurther] at hx he hd hmem
  exact
    { attempt_eq := hatt, notes_of_ne := hne, notes_eq_append := hx, ofList := he,
      distinctPositions := hd, notInResult := fun note h => (hmem note h).2.2,
      positive := fun note h => (hmem note h).2.1, spendable := fun note h => (hmem note h).1 }

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v v' : WalletView}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {modes : List ChangeMode} {notes : Pool → List Note} {mu : ChangeMode}
  {bu : TransactionBalance} {plan : SweepPlan}

/-! ## The attempt and the tests -/

/-- The attempt of the proposal of a sweep is the attempt of the result. Let
`sc.ProposalSound v a modes notes mu bu` hold, and let the managed value pool be a source value pool
of `a`. Then the attempt of the proposal of a sweep is `a`. -/
theorem sweep_attempt (hu : sc.ProposalSound v a modes notes mu bu)
    (hx : a.sources plan.pool = true) : (sc.sweep splitsOf a notes mu bu plan).attempt = a := by
  cases h : sc.sweepLists? splitsOf a notes mu bu plan with
  | none => rw [sweep_of_none h]
  | some r =>
    obtain ⟨extra, m, b⟩ := r
    rw [sweep_of_some h]
    exact Attempt.withSources_ofNotes_appendIn hu.sources (hu.notes_ne_nil hx) extra

/-- A new candidate that the wallet keeps passes the tests. Let the candidate of `notes` have the
source value pools of `a`, let `notes` hold a note in the managed value pool, and let the wallet
keep the new candidate with the further notes `extra`, with `m` and `b`. Then the proposal of the
notes with `extra` after the notes of the managed value pool, with `m` and `b`, passes the tests of
a candidate with further inputs for the lists with splits `splitsOf extra`. -/
theorem testedProposal_of_sweepBalance?
    (hsrc : (Candidate.ofNotes notes a.outputs).sources = a.sources) (hx : notes plan.pool ≠ [])
    {extra : List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : sc.sweepBalance? splitsOf a notes mu bu plan extra = some (m, b)) :
    sc.TestedProposal (splitsOf extra) a
      (Proposal.withNotes a (Note.appendIn notes plan.pool extra) m b) := by
  have ha' := Attempt.withSources_ofNotes_appendIn hsrc hx extra
  obtain ⟨_, hch, _⟩ := (sweepBalance?_eq_some_iff ..).mp h
  obtain ⟨pre, post, hl, _, hlim, hb, _⟩ := chooseChangeMode_passes_facts hch
  refine
    { attempt_eq := rfl, outputs_prefix := List.prefix_rfl
      tests := { listsChangeMode := ?_, limitTest := ?_, balance := ?_ } }
  · show m ∈ sc.modesFor (splitsOf extra)
      (a.withSources
        (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).sources).kind
      (a.withSources
        (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).sources).sourceSummary
    rw [ha', hl]
    exact List.mem_append_right pre List.mem_cons_self
  · show sc.PassesLimitTest
      (a.withSources (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).sources)
      (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs) m
    rw [ha']
    exact hlim
  · show sc.balanceCall
      (a.withSources (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).sources)
      (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs) m = .ok b
    rw [ha']
    exact hb

/-! ## The notes -/

/-- The notes of a proposal of a sweep. Let `sc.ProposalSound v a modes notes mu bu` hold, let the
managed value pool be a source value pool of `a`, and let the lists of the plan satisfy
`SweepPlan.ListsValid` for the view `v'` of the sweep. Then the facts of the notes
`plan.SweptNotes v' a notes P` hold for the proposal `P` of the sweep. The theorem has no hypothesis
that relates `v` and `v'`. -/
theorem sweep_sweptNotes (hu : sc.ProposalSound v a modes notes mu bu)
    (hx : a.sources plan.pool = true) (hvalid : plan.ListsValid v' a notes) :
    plan.SweptNotes v' a notes (sc.sweep splitsOf a notes mu bu plan) := by
  have hatt := sweep_attempt (splitsOf := splitsOf) (bu := bu) hu hx
  cases h : sc.sweepLists? splitsOf a notes mu bu plan with
  | none =>
    rw [sweep_of_none h] at hatt ⊢
    exact SweepPlan.SweptNotes.of_append hvalid hatt (fun _ _ => rfl) (List.append_nil _).symm
      (Or.inl rfl)
  | some r =>
    obtain ⟨extra, m, b⟩ := r
    obtain ⟨l, hl, j, hj1, hjl, he, _⟩ := exists_of_sweepLists?_eq_some h
    rw [sweep_of_some h] at hatt ⊢
    exact SweepPlan.SweptNotes.of_append hvalid hatt (fun y hy => Note.appendIn_of_ne hy _ _)
      (Note.appendIn_self _ _ _) (Or.inr ⟨l, hl, j, hj1, hjl, he⟩)

/-! ## Soundness -/

/-- Soundness of the proposal of a sweep. Let the unswept proposal be sound for the list
`sc.modesFor (splitsOf []) a.kind a.sourceSummary`, let `a` be an attempt of the list, let the
managed value pool `x` be a source value pool of `a`, and let the lists of the plan satisfy
`SweepPlan.ListsValid` for a view `v'`. Write `P` for the proposal of the sweep and `e` for its
further notes in `x`. Then `P` is a sound proposal with further inputs
(`SearchContext.FurtherInputsSound`), with the lists with splits `splitsOf []` of the unswept
proposal and `splitsOf e` of the tests of `P`, and with the further notes `e` in `x` and no further
note in any other value pool. The theorem has no hypothesis that the managed value pool is usable,
and no hypothesis on the lists with splits. -/
theorem sweep_sound
    (hu : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sourceSummary) notes mu bu)
    (ha : a ∈ sc.attempts lists) (hx : a.sources plan.pool = true)
    (hvalid : plan.ListsValid v' a notes) :
    sc.FurtherInputsSound v lists (splitsOf [])
      (splitsOf ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool)) a notes mu
      bu (Pool.update (fun _ => [])
        plan.pool ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool))
      (sc.sweep splitsOf a notes mu bu plan) := by
  have hs := sweep_sweptNotes (splitsOf := splitsOf) (bu := bu) hu hx hvalid
  obtain ⟨sel, hsel⟩ := hu.selection
  have hres : ∀ y, Note.DistinctPositions (notes y) := fun y => by
    rw [← hsel]
    exact sel.distinctPositions y
  refine
    { memAttempts := ha, unswept := hu, extendsNotes := fun y => ?_,
      distinctPositions := fun y => ?_, tested := ?_, positive := fun y note hmem => ?_,
      usable := fun y note hmem => ?_ }
  · by_cases hy : y = plan.pool
    · rw [hy, Pool.update_self]
      exact ⟨_, by rw [List.take_length]; exact hs.notes_eq_append⟩
    · rw [Pool.update_of_ne hy, hs.notes_of_ne y hy]
      exact ⟨0, by rw [List.take_zero, List.append_nil]⟩
  · by_cases hy : y = plan.pool
    · rw [hy, hs.notes_eq_append]
      exact (hres plan.pool).append hs.distinctPositions hs.notInResult
    · rw [hs.notes_of_ne y hy]
      exact hres y
  · cases h : sc.sweepLists? splitsOf a notes mu bu plan with
    | none =>
      rw [sweep_of_none h]
      show sc.TestedProposal (splitsOf ((notes plan.pool).drop (notes plan.pool).length)) a _
      rw [List.drop_length]
      exact testedProposal_of_proposalSound hu
    | some r =>
      obtain ⟨extra, m, b⟩ := r
      obtain ⟨_, _, _, _, _, _, hbal⟩ := exists_of_sweepLists?_eq_some h
      rw [sweep_of_some h]
      rw [Proposal.furtherNotes_eq_of_append (Note.appendIn_self notes plan.pool extra)]
      exact testedProposal_of_sweepBalance? hu.sources (hu.notes_ne_nil hx) hbal
  · obtain ⟨_, hmem'⟩ := Pool.mem_update_nil hmem
    exact hs.positive note hmem'
  · obtain ⟨hy, _⟩ := Pool.mem_update_nil hmem
    rw [hy]
    obtain ⟨hu', _⟩ := (sc.queried_eq_true_iff plan.pool).mp (sc.queried_of_mem_attempts ha _ hx)
    exact hu'

end SearchContext

end InputSelection
