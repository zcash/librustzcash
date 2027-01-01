import InputSelection.AttemptFacts

/-!
# The transparent outputs of the attempts of a search

This module holds the facts about the transparent outputs that every candidate of an attempt of the
list `SearchContext.attempts` spends:

* for a request without a source class, there is none
  (`SearchContext.outputs_eq_nil_of_no_sources`);
* for lists that agree with the view, no outpoint occurs twice among them
  (`SearchContext.outpoints_nodup_of_mem_attempts`);
* an attempt with a source value pool has the last first set of its group or a later set, or is a
  further attempt, which has no output (`SearchContext.outputs_of_source_of_mem_attempts`). So the
  list has no attempt with notes beside another first set.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}

/-- For a request without a source class, the candidates of an attempt of the list spend no
transparent output: `a.outputs = []`. -/
theorem outputs_eq_nil_of_no_sources (h : ∀ t, sc.isSourceClass t = false)
    (ha : a ∈ sc.attempts lists) : a.outputs = [] :=
  List.eq_nil_iff_forall_not_mem.mpr fun o ho => by
    have hsource := ((isOutputSet_of_mem_attempts ha).of_mem ho).1
    rw [h] at hsource
    nomatch hsource

/-- For lists that agree with the view, no outpoint occurs twice among the transparent outputs that
every candidate of an attempt of the list spends. -/
theorem outpoints_nodup_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) : (a.outputs.map SpendableOutput.outpoint).Nodup :=
  (isOutputSet_of_mem_attempts ha).outpoints_nodup hagree (locks_mem_of_mem_attempts ha)

/-- The outputs of an attempt with a source value pool. If an attempt `a` of the list has a source
value pool, then `a.outputs` is the last first set of its group, `sc.lastFirstSet lists a.locks`, or
one of the later sets, `sc.laterSets lists a.locks`, or `a` is a further attempt of its group. -/
theorem outputs_of_source_of_mem_attempts (ha : a ∈ sc.attempts lists)
    (hsome : ∃ x, a.sources x = true) :
    a.outputs = sc.lastFirstSet lists a.locks ∨ a.outputs ∈ sc.laterSets lists a.locks ∨
      a ∈ sc.furtherAttempts lists a.locks := by
  have hround : ∀ r ∈ sc.rounds lists, r.withNotes = true →
      r.outputs = sc.lastFirstSet lists r.locks ∨ r.outputs ∈ sc.laterSets lists r.locks := by
    intro r hr hnotes
    obtain ⟨_, ⟨hno, _⟩ | ⟨_, h⟩⟩ :=
      (sc.mem_groupRounds_iff lists _ r).mp (mem_groupRounds_of_mem_rounds hr).2
    · rw [hnotes] at hno
      nomatch hno
    · exact h
  rcases (sc.mem_attempts_iff lists a).mp ha with h | ⟨_, _, hfur⟩
  · refine or_assoc.mp (.inl ?_)
    cases h with
    | outputsAlone _ _ _ =>
      obtain ⟨_, hx⟩ := hsome
      exact absurd hx Bool.false_ne_true
    | @paymentPool _ r hr hnotes houtputs _ _ _ => exact houtputs ▸ hround r hr hnotes
    | @general _ r hr hnotes _ _ _ => exact hround r hr hnotes
  · exact .inr (.inr ((of_mem_furtherAttempts hfur).1.symm ▸ hfur))

end SearchContext

end InputSelection
