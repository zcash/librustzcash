import InputSelection.Rounds

/-!
# The order of the attempts of a search

This module holds the theorems about the order of the attempts of a search
(`SearchContext.attempts`):

* every attempt with the preferred lock class alone comes before every attempt with both lock
  classes (`SearchContext.attempts_pairwise_both`); within a group, the attempt in the value pool of
  the payments comes first (`SearchContext.attempts_pairwise_paymentPool`), and the other attempts
  come in the increasing order of the number of their source value pools
  (`SearchContext.attempts_pairwise_card`);
* the list has no two equal attempts (`SearchContext.attempts_nodup`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The order of the attempts -/

/-- A relation holds for each two attempts of `sc.attemptsFrom pools`, the earlier first, under
two conditions. The relation holds for each two attempts of one group, the earlier first. For
each two groups of the policy, the earlier first, the relation holds for every attempt with the
lock classes of the earlier group and every attempt with the lock classes of the later group. -/
theorem attemptsFrom_pairwise {sc : SearchContext} {pools : AttemptLocks → PoolSet}
    {R : Attempt → Attempt → Prop} (hgroup : ∀ L, (sc.group (pools L) L).Pairwise R)
    (hlocks : sc.policy.attemptLocks.Pairwise
      (fun L L' => ∀ a b, a.locks = L → b.locks = L' → R a b)) :
    (sc.attemptsFrom pools).Pairwise R := by
  rw [attemptsFrom, List.pairwise_flatMap]
  refine ⟨fun L _ => hgroup L, hlocks.imp fun h a ha b hb => ?_⟩
  exact h a b (locks_of_mem_group ha) (locks_of_mem_group hb)

/-- A relation holds for each two attempts of one group, the earlier first, under two conditions.
The relation holds for each two attempts of `Attempt.generalAttempts pools L`, the earlier first.
The relation holds for the attempt in the value pool of the payments and every attempt of
`Attempt.generalAttempts pools L`. -/
theorem group_pairwise {sc : SearchContext} {pools : PoolSet} {L : AttemptLocks}
    {R : Attempt → Attempt → Prop} (hg : (Attempt.generalAttempts pools L).Pairwise R)
    (hpp : ∀ a ∈ (Attempt.paymentPool? sc.payouts pools L).toList,
      ∀ b ∈ Attempt.generalAttempts pools L, R a b) :
    (sc.group pools L).Pairwise R := by
  have hone : (Attempt.paymentPool? sc.payouts pools L).toList.Pairwise R := by
    cases Attempt.paymentPool? sc.payouts pools L with
    | none => exact List.Pairwise.nil
    | some a => exact List.pairwise_singleton R a
  exact List.Pairwise.filter _ (List.pairwise_append.mpr ⟨hone, hg, hpp⟩)

/-- For each two attempts of `sc.attemptsFrom pools`, if the earlier has both lock classes, the
later has both lock classes. -/
theorem attemptsFrom_pairwise_both (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) := by
  refine attemptsFrom_pairwise (fun L => List.pairwise_of_forall_mem_list ?_) ?_
  · intro a ha b hb h
    rw [locks_of_mem_group hb, ← locks_of_mem_group ha]
    exact h
  · refine sc.policy.pairwise_both_attemptLocks.imp fun hLL' a b ha hb h => ?_
    rw [hb]
    rw [ha] at h
    exact hLL' h

/-- For each two attempts of `sc.attemptsFrom pools` with the same lock classes, the later has the
kind `general`: in each group, the attempt in the value pool of the payments comes first. -/
theorem attemptsFrom_pairwise_paymentPool (sc : SearchContext)
    (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) := by
  refine attemptsFrom_pairwise (fun L => group_pairwise ?_ ?_) ?_
  · exact List.pairwise_of_forall_mem_list fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · refine sc.policy.nodup_attemptLocks.imp fun hne a b ha hb heq => ?_
    rw [ha, hb] at heq
    exact absurd heq hne

/-- For each two attempts of `sc.attemptsFrom pools` with the same lock classes, if the earlier
has the kind `general`, it has fewer source value pools than the later. -/
theorem attemptsFrom_pairwise_card (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise
      (fun a b => a.locks = b.locks → a.kind = .general → a.sources.card < b.sources.card) := by
  refine attemptsFrom_pairwise (fun L => group_pairwise ?_ ?_) ?_
  · exact (Attempt.pairwise_card_generalAttempts (pools L) L).imp fun h _ _ => h
  · intro a ha _ _ _ hgeneral
    rw [Attempt.kind_of_mem_toList_paymentPool? ha] at hgeneral
    nomatch hgeneral
  · refine sc.policy.nodup_attemptLocks.imp fun hne a b ha hb heq => ?_
    rw [ha, hb] at heq
    exact absurd heq hne

/-- The list `sc.attemptsFrom pools` has no two equal attempts. -/
theorem attemptsFrom_nodup (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Nodup :=
  ((sc.attemptsFrom_pairwise_paymentPool pools).and (sc.attemptsFrom_pairwise_card pools)).imp
    fun ⟨hfirst, hcard⟩ heq => by
      subst heq
      exact Nat.lt_irrefl _ (hcard rfl (hfirst rfl))

/-- Every attempt with the preferred lock class alone comes before every attempt with both lock
classes: for each two attempts of the list, if the earlier has both lock classes, the later has
both lock classes. -/
theorem attempts_pairwise_both (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) :=
  sc.attemptsFrom_pairwise_both _

/-- Within a group, the attempt in the value pool of the payments comes first: for each two
attempts of the list with the same lock classes, the later has the kind `general`. -/
theorem attempts_pairwise_paymentPool (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) :=
  sc.attemptsFrom_pairwise_paymentPool _

/-- Within a group, the attempts with the kind `general` come in the increasing order of the
number of their source value pools: for each two attempts of the list with the same lock classes,
if the earlier has the kind `general`, it has fewer source value pools than the later. -/
theorem attempts_pairwise_card (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise
      (fun a b => a.locks = b.locks → a.kind = .general → a.sources.card < b.sources.card) :=
  sc.attemptsFrom_pairwise_card _

/-- The list of the attempts of a search has no two equal attempts. -/
theorem attempts_nodup (sc : SearchContext) (lists : SearchLists) : (sc.attempts lists).Nodup :=
  sc.attemptsFrom_nodup _

end SearchContext

end InputSelection
