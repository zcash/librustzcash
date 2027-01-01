import InputSelection.RequestAttempts

/-!
# The order of the rounds and of the attempts of a search

This module holds the theorems about the order of the rounds of a request (`SearchContext.rounds`)
and of the attempts of a search (`SearchContext.attempts`):

* for the rounds: a round with both lock classes comes after every round with one lock class
  (`SearchContext.rounds_pairwise_both`); of two rounds with the same lock classes, the later has
  the outputs of the earlier followed by at least one output (`SearchContext.groupRounds_pairwise`,
  `SearchContext.rounds_pairwise_grow`), so the later has a transparent output, and the two have
  different sets of outputs (`SearchContext.rounds_pairwise_outputs`);
* for a list of rounds with these two properties: a relation that holds for each two attempts, the
  earlier first (`SearchContext.attemptsFrom_pairwise`, `SearchContext.roundAttempts_pairwise`);
* for the attempts of a search: every attempt with the preferred lock class alone comes before every
  attempt with both lock classes (`SearchContext.attempts_pairwise_both`); within a group, the
  attempt in the value pool of the payments comes first
  (`SearchContext.attempts_pairwise_paymentPool`), the sets of transparent outputs grow
  (`SearchContext.attempts_pairwise_outputs`), and with one set, the attempts of the kind `general`
  come in the increasing order of the number of their source value pools
  (`SearchContext.attempts_pairwise_card`);
* the list has no two equal attempts (`SearchContext.attempts_nodup`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The order of the rounds -/

/-- The rounds of a group have sets that grow strictly: for each two rounds of
`sc.groupRounds lists L`, the outputs of the later are those of the earlier followed by at least one
output. So no two rounds of a group have the same set, and the last first set occurs once, with
notes. -/
theorem groupRounds_pairwise (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    (sc.groupRounds lists L).Pairwise fun r r' => ∃ s, s ≠ [] ∧ r'.outputs = r.outputs ++ s := by
  have hfirst : (sc.firstSets lists L).Pairwise fun X Y => ∃ s, s ≠ [] ∧ Y = X ++ s :=
    SpendableOutput.growingSets_pairwise ..
  have hlater : (sc.laterSets lists L).Pairwise fun X Y => ∃ s, s ≠ [] ∧ Y = X ++ s :=
    SpendableOutput.growingSets_pairwise ..
  have hmem : ∀ Y ∈ sc.laterSets lists L, ∃ s, s ≠ [] ∧ Y = sc.lastFirstSet lists L ++ s := by
    intro Y hY
    obtain ⟨s, _, hne, h, _⟩ := SpendableOutput.of_mem_growingSets hY
    exact ⟨s, hne, h⟩
  have hdrop : (sc.firstSets lists L).dropLast.Pairwise (fun X Y => ∃ s, s ≠ [] ∧ Y = X ++ s) ∧
      ∀ X ∈ (sc.firstSets lists L).dropLast, ∃ s, s ≠ [] ∧ sc.lastFirstSet lists L = X ++ s := by
    unfold lastFirstSet
    cases hlast : (sc.firstSets lists L).getLast? with
    | none =>
      rw [List.getLast?_eq_none_iff.mp hlast]
      exact ⟨List.Pairwise.nil, fun _ h => absurd h List.not_mem_nil⟩
    | some X =>
      obtain ⟨init, hinit⟩ := List.getLast?_eq_some_iff.mp hlast
      rw [hinit] at hfirst ⊢
      rw [List.dropLast_concat]
      obtain ⟨h1, _, h3⟩ := List.pairwise_append.mp hfirst
      exact ⟨h1, fun Y hY => h3 Y hY X List.mem_cons_self⟩
  rw [groupRounds, List.pairwise_append, List.pairwise_map, List.pairwise_map]
  refine ⟨hdrop.1, List.pairwise_cons.mpr ⟨hmem, hlater⟩, ?_⟩
  intro r hr r' hr'
  obtain ⟨X, hX, rfl⟩ := List.mem_map.mp hr
  obtain ⟨Y, hY, rfl⟩ := List.mem_map.mp hr'
  obtain ⟨s, hs, hlast⟩ := hdrop.2 X hX
  cases List.mem_cons.mp hY with
  | inl h => exact ⟨s, hs, h.trans hlast⟩
  | inr h =>
    obtain ⟨s', _, hYs⟩ := hmem Y h
    refine ⟨s ++ s', fun h => hs (List.append_eq_nil_iff.mp h).1, ?_⟩
    show Y = X ++ (s ++ s')
    rw [hYs, hlast, List.append_assoc]

/-- For each two rounds of a request with the same lock classes, the outputs of the later are those
of the earlier followed by at least one output. -/
theorem rounds_pairwise_grow (sc : SearchContext) (lists : SearchLists) :
    (sc.rounds lists).Pairwise fun r r' =>
      r.locks = r'.locks → ∃ s, s ≠ [] ∧ r'.outputs = r.outputs ++ s := by
  rw [rounds, List.pairwise_flatMap]
  refine ⟨fun L _ => ?_, sc.policy.nodup_attemptLocks.imp fun hne r hr r' hr' heq => ?_⟩
  · refine (sc.groupRounds_pairwise lists L).imp ?_
    exact fun h _ => h
  rw [((sc.mem_groupRounds_iff lists _ r).mp hr).1,
    ((sc.mem_groupRounds_iff lists _ r').mp hr').1] at heq
  exact absurd heq hne

/-- For each two rounds of a request, if the earlier has both lock classes, the later has both lock
classes. -/
theorem rounds_pairwise_both (sc : SearchContext) (lists : SearchLists) :
    (sc.rounds lists).Pairwise (fun r r' => r.locks.both = true → r'.locks.both = true) := by
  rw [rounds, List.pairwise_flatMap]
  refine ⟨fun L _ => List.pairwise_of_forall_mem_list fun r hr r' hr' h => ?_,
    sc.policy.pairwise_both_attemptLocks.imp fun hLL r hr r' hr' h => ?_⟩
  · rw [((sc.mem_groupRounds_iff lists _ r').mp hr').1]
    rw [((sc.mem_groupRounds_iff lists _ r).mp hr).1] at h
    exact h
  · rw [((sc.mem_groupRounds_iff lists _ r').mp hr').1]
    rw [((sc.mem_groupRounds_iff lists _ r).mp hr).1] at h
    exact hLL h

/-- For each two rounds of a request with the same lock classes, the later has a transparent output,
and the two have different sets of transparent outputs. -/
theorem rounds_pairwise_outputs (sc : SearchContext) (lists : SearchLists) :
    (sc.rounds lists).Pairwise (fun r r' =>
      r.locks = r'.locks → r'.outputs ≠ [] ∧ r.outputs ≠ r'.outputs) :=
  (sc.rounds_pairwise_grow lists).imp fun h hl => by
    obtain ⟨s, hs, hout⟩ := h hl
    rw [hout]
    exact ⟨fun h => hs (List.append_eq_nil_iff.mp h).2,
      fun h => hs (List.append_right_eq_self.mp h.symm)⟩

/-! ## The order of the attempts -/

/-- A relation holds for each two attempts of `sc.attemptsFrom pools rs`, the earlier first, under
two conditions. The relation `R` holds for each two attempts of one round of `rs`, the earlier
first. For each two rounds of `rs`, the earlier first, a relation `S` on rounds holds, and `S r r'`
implies `R` for every attempt with the lock classes and the outputs of `r` and every attempt with
those of `r'` that is an attempt of `r'` for some value pools. -/
theorem attemptsFrom_pairwise {sc : SearchContext} {pools : AttemptLocks → PoolSet}
    {rs : List Round} {R : Attempt → Attempt → Prop} {S : Round → Round → Prop}
    (hround : ∀ r ∈ rs, (sc.roundAttempts (pools r.locks) r).Pairwise R) (hrounds : rs.Pairwise S)
    (hS : ∀ {r r' : Round}, S r r' → ∀ a, a.locks = r.locks → a.outputs = r.outputs →
      ∀ b ∈ sc.roundAttempts (pools r'.locks) r', R a b) :
    (sc.attemptsFrom pools rs).Pairwise R := by
  rw [attemptsFrom, List.pairwise_flatMap]
  refine ⟨hround, hrounds.imp fun h a ha b hb => ?_⟩
  obtain ⟨hl, ho⟩ := locks_and_outputs_of_mem_roundAttempts ha
  exact hS h a hl ho b hb

/-- A relation holds for each two attempts of one round, the earlier first, under three conditions.
The relation holds for each two attempts of `Attempt.generalAttempts pools r.locks r.outputs`, the
earlier first. It holds for the attempt in the value pool of the payments and every attempt of that
list. And it holds for the attempt with the outputs of the round alone and every attempt of that
list. -/
theorem roundAttempts_pairwise {sc : SearchContext} {pools : PoolSet} {r : Round}
    {R : Attempt → Attempt → Prop}
    (hg : (Attempt.generalAttempts pools r.locks r.outputs).Pairwise R)
    (hpp : ∀ a ∈ (Attempt.paymentPool? sc.payouts pools r.locks).toList,
      ∀ b ∈ Attempt.generalAttempts pools r.locks r.outputs, R a b)
    (halone : ∀ a ∈ r.outputsAttempt?.toList,
      ∀ b ∈ Attempt.generalAttempts pools r.locks r.outputs, R a b) :
    (sc.roundAttempts pools r).Pairwise R := by
  have hopt : ∀ o : Option Attempt, o.toList.Pairwise R := by
    intro o
    cases o with
    | none => exact List.Pairwise.nil
    | some a => exact List.pairwise_singleton R a
  refine List.Pairwise.filter _ (List.pairwise_append.mpr ⟨hopt _, ?_, ?_⟩)
  · unfold Round.notesAttempts
    split
    · split
      · exact List.pairwise_append.mpr ⟨hopt _, hg, hpp⟩
      · exact hg
    · exact List.Pairwise.nil
  · intro a ha b hb
    obtain ⟨houtputs, _⟩ := (r.mem_toList_outputsAttempt?_iff a).mp ha
    unfold Round.notesAttempts at hb
    rw [ite_eq_right houtputs, List.nil_append] at hb
    split at hb
    · exact halone a ha b hb
    · exact absurd hb List.not_mem_nil

/-- Every attempt with the preferred lock class alone comes before every attempt with both lock
classes: for each two attempts of the list, if the earlier has both lock classes, the later has
both lock classes. -/
theorem attempts_pairwise_both (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) := by
  rw [attempts_eq_attemptsFrom]
  refine attemptsFrom_pairwise (fun r _ => List.pairwise_of_forall_mem_list ?_)
    (sc.rounds_pairwise_both lists) ?_
  · intro a ha b hb h
    rw [(locks_and_outputs_of_mem_roundAttempts hb).1,
      ← (locks_and_outputs_of_mem_roundAttempts ha).1]
    exact h
  · intro r r' hS a hl _ b hb h
    rw [(locks_and_outputs_of_mem_roundAttempts hb).1]
    rw [hl] at h
    exact hS h

/-- Within a group, the attempt in the value pool of the payments comes first: for each two
attempts of the list with the same lock classes, the later has the kind `general`. -/
theorem attempts_pairwise_paymentPool (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) := by
  rw [attempts_eq_attemptsFrom]
  refine attemptsFrom_pairwise (fun r _ => roundAttempts_pairwise ?_ ?_ ?_)
    (sc.rounds_pairwise_outputs lists) ?_
  · exact List.pairwise_of_forall_mem_list fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · intro r r' hS a hl _ b hb h
    obtain ⟨hne, _⟩ := hS (by rw [← hl, h, (locks_and_outputs_of_mem_roundAttempts hb).1])
    obtain ⟨_, hm⟩ := (mem_roundAttempts_iff ..).mp hb
    rcases hm with hm | hm
    · obtain ⟨_, rfl⟩ := (r'.mem_toList_outputsAttempt?_iff b).mp hm
      rfl
    · obtain ⟨_, ⟨ho, _⟩ | ⟨_, _, _, rfl⟩⟩ := (r'.mem_notesAttempts_iff _ _ b).mp hm
      · exact absurd ho hne
      · rfl

/-- Within a group and one set of transparent outputs, the attempts with the kind `general` come in
the increasing order of the number of their source value pools: for each two attempts of the list
with the same lock classes and the same outputs, if the earlier has the kind `general`, it has fewer
source value pools than the later. -/
theorem attempts_pairwise_card (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks → a.outputs = b.outputs →
      a.kind = .general → a.sources.card < b.sources.card) := by
  rw [attempts_eq_attemptsFrom]
  refine attemptsFrom_pairwise (fun r _ => roundAttempts_pairwise ?_ ?_ ?_)
    (sc.rounds_pairwise_outputs lists) ?_
  · exact (Attempt.pairwise_card_generalAttempts _ r.locks r.outputs).imp fun h _ _ _ => h
  · intro a ha _ _ _ _ hgeneral
    rw [Attempt.kind_of_mem_toList_paymentPool? ha] at hgeneral
    nomatch hgeneral
  · intro a ha b hb _ _ _
    obtain ⟨_, rfl⟩ := (r.mem_toList_outputsAttempt?_iff a).mp ha
    obtain ⟨k, hk1, hk2, rfl⟩ := (Attempt.mem_generalAttempts_iff ..).mp hb
    show 0 < PoolSet.card (PoolSet.firstPools _ k)
    rw [PoolSet.card_firstPools]
    omega
  · intro r r' hS a hl ho b hb h ho' _
    obtain ⟨hbl, hbo⟩ := locks_and_outputs_of_mem_roundAttempts hb
    exact absurd (by rw [← ho, ho', hbo]) (hS (by rw [← hl, h, hbl])).2

/-- Within a group, the sets of transparent outputs grow: for each two attempts of the list with the
same lock classes, the outputs of the later are those of the earlier, followed by further outputs or
by none. -/
theorem attempts_pairwise_outputs (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks →
      ∃ s, b.outputs = a.outputs ++ s) := by
  rw [attempts_eq_attemptsFrom]
  refine attemptsFrom_pairwise (fun r _ => List.pairwise_of_forall_mem_list ?_)
    (sc.rounds_pairwise_grow lists) ?_
  · intro a ha b hb _
    rw [(locks_and_outputs_of_mem_roundAttempts ha).2,
      (locks_and_outputs_of_mem_roundAttempts hb).2]
    exact ⟨[], (List.append_nil _).symm⟩
  · intro r r' hS a hl ho b hb h
    obtain ⟨hbl, hbo⟩ := locks_and_outputs_of_mem_roundAttempts hb
    obtain ⟨s, _, hs⟩ := hS (by rw [← hl, h, hbl])
    exact ⟨s, by rw [hbo, ho, hs]⟩

/-- The list of the attempts of a search has no two equal attempts. -/
theorem attempts_nodup (sc : SearchContext) (lists : SearchLists) : (sc.attempts lists).Nodup :=
  ((sc.attempts_pairwise_paymentPool lists).and (sc.attempts_pairwise_card lists)).imp
    fun ⟨hfirst, hcard⟩ heq => by
      subst heq
      exact Nat.lt_irrefl _ (hcard rfl rfl (hfirst rfl))

end SearchContext

end InputSelection
