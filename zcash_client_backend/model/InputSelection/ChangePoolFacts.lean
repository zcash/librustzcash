import InputSelection.ChangeStrategy

/-!
# The facts about the value pools of the shielded change of a change strategy

This module holds the facts about the lists of value pools for the shielded change of a change
strategy of the wallet: `ChangeStrategy.generalPools` and `ChangeStrategy.changePools`. The facts
hold for every change strategy, for all closure states, for every set of value pools in which the
account can receive change, for both kinds of attempt and for every source summary.

* The forms of `ChangeStrategy.changePools` (`ChangeStrategy.changePools_cases`).
* The account can receive change in each value pool of the lists. Each is open or a source value
  pool, and in the first stage of closure its notes are the only source class
  (`ChangeStrategy.of_mem_generalPools`, `ChangeStrategy.of_mem_changePools`).
* Each value pool occurs at most once (`ChangeStrategy.nodup_generalPools`,
  `ChangeStrategy.nodup_changePools`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace ChangeStrategy

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet}
  {k : AttemptKind} {src : SourceSummary}

/-! ## The value pools of the shielded change -/

/-- The value pools of `generalPools`. If `x` is an element of
`generalPools closures canReceive src`, then `canReceive x = true`, and `x` is open or its notes are
the only source class: `closures x = .notClosed` or `src.OnlySource x`. -/
theorem of_mem_generalPools {x : Pool} (h : x ∈ generalPools closures canReceive src) :
    canReceive x = true ∧ (closures x = .notClosed ∨ src.OnlySource x) := by
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen, PoolClosures.mem_poolsIn_iff, Bool.and_eq_true] at h
    exact ⟨h.1.2, Or.inr (of_decide_eq_true h.1.1)⟩
  · rw [generalPools_of_open hopen, PoolClosures.mem_poolsIn_iff] at h
    exact ⟨h.1, Or.inl h.2⟩

/-- The list `generalPools closures canReceive src` has each value pool at most once. -/
theorem nodup_generalPools (closures : PoolClosures) (canReceive : PoolSet) (src : SourceSummary) :
    (generalPools closures canReceive src).Nodup := by
  have hin : ∀ state V, (closures.poolsIn state V).Nodup := fun _ V =>
    List.pairwise_reverse.mpr ((V.nodup_members.filter _).imp fun h => h.symm)
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen]
    exact hin _ _
  · rw [generalPools_of_open hopen]
    exact hin _ _

/-- The forms of `changePools`: the value pools of `sourcePools`, or the value pools of
`generalPools`, or the value pools of `generalPools` with the fallback value pool first. -/
theorem changePools_cases (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    s.changePools closures canReceive k src = sourcePools closures canReceive src ∨
      s.changePools closures canReceive k src = generalPools closures canReceive src ∨
      (s.fallbackPool ∈ generalPools closures canReceive src ∧
        s.changePools closures canReceive k src =
          s.fallbackPool :: (generalPools closures canReceive src).erase s.fallbackPool) := by
  unfold changePools
  split
  · split
    · exact Or.inl rfl
    · exact Or.inr (Or.inl rfl)
  · split
    next h => exact Or.inr (Or.inr ⟨h, rfl⟩)
    next => exact Or.inr (Or.inl rfl)

/-- The value pools of `changePools`. If `x` is an element of
`s.changePools closures canReceive k src`, then three facts hold: `canReceive x = true`; `x` is open
or a source value pool, `closures x = .notClosed` or `src.pools x = true`; and if `x` is in the
first stage of closure, then the notes of `x` are the only source class, `src.OnlySource x`. -/
theorem of_mem_changePools {x : Pool} (h : x ∈ s.changePools closures canReceive k src) :
    canReceive x = true ∧ (closures x = .notClosed ∨ src.pools x = true) ∧
      (closures x = .firstStage → src.OnlySource x) := by
  have hgeneral : x ∈ generalPools closures canReceive src →
      canReceive x = true ∧ (closures x = .notClosed ∨ src.pools x = true) ∧
        (closures x = .firstStage → src.OnlySource x) := fun hx =>
    have ⟨hrecv, hor⟩ := of_mem_generalPools hx
    ⟨hrecv, hor.imp_right SourceSummary.OnlySource.pools_eq_true, fun hfirst =>
      hor.resolve_left fun hopen => Closure.noConfusion (hopen.symm.trans hfirst)⟩
  rcases s.changePools_cases closures canReceive k src with he | he | ⟨hf, he⟩ <;> rw [he] at h
  · obtain ⟨hU, hrecv, honly⟩ := mem_sourcePools_iff.mp h
    exact ⟨hrecv, Or.inr hU, honly⟩
  · exact hgeneral h
  · rcases List.mem_cons.mp h with rfl | h
    · exact hgeneral hf
    · exact hgeneral (List.mem_of_mem_erase h)

/-- The list `s.changePools closures canReceive k src` has each value pool at most once. -/
theorem nodup_changePools (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) : (s.changePools closures canReceive k src).Nodup := by
  have hg := nodup_generalPools closures canReceive src
  rcases s.changePools_cases closures canReceive k src with he | he | ⟨_, he⟩ <;> rw [he]
  · exact src.pools.nodup_members.filter _
  · exact hg
  · exact List.nodup_cons.mpr ⟨fun h => (hg.mem_erase_iff.mp h).1 rfl, hg.erase _⟩

end ChangeStrategy

end InputSelection
