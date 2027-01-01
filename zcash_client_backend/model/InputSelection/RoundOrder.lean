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
  (`SearchContext.attempts_pairwise_paymentPool`), and the further attempts come last
  (`SearchContext.attempts_pairwise_further`);
* for the ordinary attempts of a group: the sets of transparent outputs grow
  (`SearchContext.ordinaryAttempts_pairwise_outputs`, `SearchContext.attempts_pairwise_outputs`),
  and with one set, the attempts of the kind `general` come in the increasing order of the number of
  their source value pools (`SearchContext.ordinaryAttempts_pairwise_card`,
  `SearchContext.attempts_pairwise_card`);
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

/-! ### The ordinary attempts of a group -/

/-- Of the ordinary attempts of a group, only the first can have the kind `paymentPool`: for each
two of them, the later has the kind `general`. -/
theorem ordinaryAttempts_pairwise_paymentPool (sc : SearchContext) (lists : SearchLists)
    (L : AttemptLocks) :
    (sc.ordinaryAttempts lists L).Pairwise fun _ b => b.kind = .general := by
  refine attemptsFrom_pairwise (fun r _ => roundAttempts_pairwise ?_ ?_ ?_)
    (sc.groupRounds_pairwise lists L) ?_
  · exact List.pairwise_of_forall_mem_list fun _ _ _ hb => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb => Attempt.kind_of_mem_generalAttempts hb
  · intro r r' hS _ _ _ b hb
    obtain ⟨s, hs, hout⟩ := hS
    have hne : r'.outputs ≠ [] := fun h => hs (List.append_eq_nil_iff.mp (hout.symm.trans h)).2
    obtain ⟨_, hm⟩ := (mem_roundAttempts_iff ..).mp hb
    rcases hm with hm | hm
    · obtain ⟨_, rfl⟩ := (r'.mem_toList_outputsAttempt?_iff b).mp hm
      rfl
    · obtain ⟨_, ⟨ho, _⟩ | ⟨_, _, _, rfl⟩⟩ := (r'.mem_notesAttempts_iff _ _ b).mp hm
      · exact absurd ho hne
      · rfl

/-- Of the ordinary attempts of a group with one set of transparent outputs, those of the kind
`general` come in the increasing order of the number of their source value pools. -/
theorem ordinaryAttempts_pairwise_card (sc : SearchContext) (lists : SearchLists)
    (L : AttemptLocks) :
    (sc.ordinaryAttempts lists L).Pairwise fun a b =>
      a.outputs = b.outputs → a.kind = .general → a.sources.card < b.sources.card := by
  refine attemptsFrom_pairwise (fun r _ => roundAttempts_pairwise ?_ ?_ ?_)
    (sc.groupRounds_pairwise lists L) ?_
  · exact (Attempt.pairwise_card_generalAttempts _ r.locks r.outputs).imp fun h _ _ => h
  · intro a ha _ _ _ hgeneral
    rw [Attempt.kind_of_mem_toList_paymentPool? ha] at hgeneral
    nomatch hgeneral
  · intro a ha b hb _ _
    obtain ⟨_, rfl⟩ := (r.mem_toList_outputsAttempt?_iff a).mp ha
    obtain ⟨k, hk1, hk2, rfl⟩ := (Attempt.mem_generalAttempts_iff ..).mp hb
    show 0 < PoolSet.card (PoolSet.firstPools _ k)
    rw [PoolSet.card_firstPools]
    omega
  · intro r r' hS a _ ho b hb ho' _
    obtain ⟨s, hs, hout⟩ := hS
    rw [ho, (locks_and_outputs_of_mem_roundAttempts hb).2] at ho'
    exact absurd (List.append_right_eq_self.mp (hout.symm.trans ho'.symm)) hs

/-- The sets of transparent outputs of the ordinary attempts of a group grow: for each two of them,
the outputs of the later are those of the earlier, followed by further outputs or by none. -/
theorem ordinaryAttempts_pairwise_outputs (sc : SearchContext) (lists : SearchLists)
    (L : AttemptLocks) :
    (sc.ordinaryAttempts lists L).Pairwise fun a b => ∃ s, b.outputs = a.outputs ++ s := by
  refine attemptsFrom_pairwise (fun r _ => List.pairwise_of_forall_mem_list ?_)
    (sc.groupRounds_pairwise lists L) ?_
  · intro a ha b hb
    rw [(locks_and_outputs_of_mem_roundAttempts ha).2,
      (locks_and_outputs_of_mem_roundAttempts hb).2]
    exact ⟨[], (List.append_nil _).symm⟩
  · intro r r' hS a _ ho b hb
    obtain ⟨s, _, hs⟩ := hS
    exact ⟨s, by rw [(locks_and_outputs_of_mem_roundAttempts hb).2, ho, hs]⟩

/-! ### The attempts of a search -/

/-- A relation holds for each two attempts of a search, the earlier first, under four conditions.
For each group of the policy, the relation `R` holds for each two ordinary attempts, for each two
further attempts, and for an ordinary attempt and a further attempt, the earlier first. And `R a b`
holds for each two attempts with different lock classes, when `b` has both lock classes if `a` has
both. -/
theorem attempts_pairwise {sc : SearchContext} {lists : SearchLists} {R : Attempt → Attempt → Prop}
    (hord : ∀ L, (sc.ordinaryAttempts lists L).Pairwise R)
    (hfur : ∀ L, (sc.furtherAttempts lists L).Pairwise R)
    (hboth : ∀ L, ∀ a ∈ sc.ordinaryAttempts lists L, ∀ b ∈ sc.furtherAttempts lists L, R a b)
    (hgroups : ∀ a b, a.locks ≠ b.locks → (a.locks.both = true → b.locks.both = true) → R a b) :
    (sc.attempts lists).Pairwise R := by
  have hlocks : ∀ {L a}, a ∈ sc.ordinaryAttempts lists L ++ sc.furtherAttempts lists L →
      a.locks = L := fun ha => (List.mem_append.mp ha).elim locks_of_mem_ordinaryAttempts
        fun h => (of_mem_furtherAttempts h).1
  rw [attempts, List.pairwise_flatMap]
  refine ⟨fun L _ => List.pairwise_append.mpr ⟨hord L, hfur L, hboth L⟩, ?_⟩
  refine (sc.policy.nodup_attemptLocks.and sc.policy.pairwise_both_attemptLocks).imp ?_
  intro L L' ⟨hne, hLL⟩ a ha b hb
  refine hgroups a b ?_ ?_ <;> rw [hlocks ha, hlocks hb]
  · exact hne
  · exact hLL

/-- Every attempt with the preferred lock class alone comes before every attempt with both lock
classes: for each two attempts of the list, if the earlier has both lock classes, the later has
both lock classes. -/
theorem attempts_pairwise_both (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) := by
  refine attempts_pairwise (fun L => ?_) (fun L => ?_) (fun L a ha b hb h => ?_) fun _ _ _ h => h
  · refine List.pairwise_of_forall_mem_list fun a ha b hb h => ?_
    rw [locks_of_mem_ordinaryAttempts hb, ← locks_of_mem_ordinaryAttempts ha]
    exact h
  · refine List.pairwise_of_forall_mem_list fun a ha b hb h => ?_
    rw [(of_mem_furtherAttempts hb).1, ← (of_mem_furtherAttempts ha).1]
    exact h
  · rw [(of_mem_furtherAttempts hb).1, ← locks_of_mem_ordinaryAttempts ha]
    exact h

/-- Within a group, the attempt in the value pool of the payments comes first: for each two
attempts of the list with the same lock classes, the later has the kind `general`. -/
theorem attempts_pairwise_paymentPool (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) := by
  refine attempts_pairwise (fun L => ?_)
    (fun _ => List.pairwise_of_forall_mem_list fun _ _ _ hb _ => (of_mem_furtherAttempts hb).2.1)
    (fun _ _ _ _ hb _ => (of_mem_furtherAttempts hb).2.1) fun _ _ hne _ h => absurd h hne
  refine List.Pairwise.imp ?_ (sc.ordinaryAttempts_pairwise_paymentPool lists L)
  exact fun h _ => h

/-- Within a group, the further attempts come last: for each two attempts of the list with the same
lock classes, if the earlier is a further attempt, so is the later. -/
theorem attempts_pairwise_further (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks →
      a ∈ sc.furtherAttempts lists a.locks → b ∈ sc.furtherAttempts lists b.locks) := by
  have hmem : ∀ {L b}, b ∈ sc.furtherAttempts lists L → b ∈ sc.furtherAttempts lists b.locks :=
    fun hb => (of_mem_furtherAttempts hb).1.symm ▸ hb
  refine attempts_pairwise (fun L => ?_) (fun L => ?_) (fun L a ha b hb _ _ => hmem hb)
    fun _ _ hne _ h => absurd h hne
  · refine List.pairwise_of_forall_mem_list fun a ha _ _ _ h => ?_
    rw [locks_of_mem_ordinaryAttempts ha] at h
    exact absurd ha (not_mem_ordinaryAttempts_of_mem_furtherAttempts h)
  · exact List.pairwise_of_forall_mem_list fun _ _ _ hb _ _ => hmem hb

/-- A relation holds for each two attempts of a search with the same lock classes of which the later
is an ordinary attempt, the earlier first, when it holds for each two ordinary attempts of each
group. The earlier of two such attempts is an ordinary attempt too. -/
theorem attempts_pairwise_ordinary {sc : SearchContext} {lists : SearchLists}
    {R : Attempt → Attempt → Prop} (hord : ∀ L, (sc.ordinaryAttempts lists L).Pairwise R) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks →
      b ∈ sc.ordinaryAttempts lists b.locks → R a b) := by
  have hnot : ∀ {L b}, b ∈ sc.furtherAttempts lists L → b ∉ sc.ordinaryAttempts lists b.locks :=
    fun hb => (of_mem_furtherAttempts hb).1.symm ▸
      not_mem_ordinaryAttempts_of_mem_furtherAttempts hb
  refine attempts_pairwise (fun L => ?_)
    (fun L => List.pairwise_of_forall_mem_list fun _ _ _ hb _ h => absurd h (hnot hb))
    (fun L _ _ _ hb _ h => absurd h (hnot hb)) fun _ _ hne _ h => absurd h hne
  refine List.Pairwise.imp ?_ (hord L)
  exact fun h _ _ => h

/-- Within a group and one set of transparent outputs, the ordinary attempts with the kind `general`
come in the increasing order of the number of their source value pools: for each two attempts of the
list with the same lock classes and the same outputs of which the later is an ordinary attempt, if
the earlier has the kind `general`, it has fewer source value pools than the later. -/
theorem attempts_pairwise_card (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks →
      b ∈ sc.ordinaryAttempts lists b.locks →
        a.outputs = b.outputs → a.kind = .general → a.sources.card < b.sources.card) :=
  attempts_pairwise_ordinary (sc.ordinaryAttempts_pairwise_card lists)

/-- Within a group, the sets of transparent outputs of the ordinary attempts grow: for each two
attempts of the list with the same lock classes of which the later is an ordinary attempt, the
outputs of the later are those of the earlier, followed by further outputs or by none. A further
attempt has no output (`SearchContext.of_mem_furtherAttempts`). -/
theorem attempts_pairwise_outputs (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks →
      b ∈ sc.ordinaryAttempts lists b.locks → ∃ s, b.outputs = a.outputs ++ s) :=
  attempts_pairwise_ordinary (sc.ordinaryAttempts_pairwise_outputs lists)

/-- The list of the attempts of a search has no two equal attempts. -/
theorem attempts_nodup (sc : SearchContext) (lists : SearchLists) : (sc.attempts lists).Nodup :=
  attempts_pairwise
    (fun L => ((sc.ordinaryAttempts_pairwise_paymentPool lists L).and
      (sc.ordinaryAttempts_pairwise_card lists L)).imp fun ⟨hkind, hcard⟩ heq =>
        Nat.lt_irrefl _ (heq ▸ hcard (congrArg _ heq) (heq ▸ hkind)))
    (sc.furtherAttempts_nodup lists)
    (fun _ _ ha _ hb heq => not_mem_ordinaryAttempts_of_mem_furtherAttempts hb (heq ▸ ha))
    fun _ _ hne _ heq => hne (congrArg _ heq)

end SearchContext

end InputSelection
