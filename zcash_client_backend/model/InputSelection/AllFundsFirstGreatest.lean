import InputSelection.AllFundsSelection
import InputSelection.ChoiceOrder

/-!
# The first choice with the greatest residual

This module holds what the selection of an all-funds request keeps, without the choices that the
wallet takes on the way. A choice within the limits (`AllFundsRequest.ChoiceWithinLimits`) is the
first one with the greatest residual (`AllFundsRequest.IsFirstGreatest`) when no other has a greater
residual, and every other one with the same residual comes later in the order of the choices
(`CountChoices.Precedes`) for the named input classes.

The module holds these theorems:

* at most one choice is the first one with the greatest residual
  (`AllFundsRequest.IsFirstGreatest.unique`);
* every choice within the limits with the greatest residual is one that the wallet takes
  (`AllFundsRequest.ChoiceWithinLimits.mem_takenChoices`);
* a selection that ends without an error keeps a choice exactly when the choice is the first one
  with the greatest residual (`AllFundsRequest.kept_eq_some_iff_isFirstGreatest`). So the kept
  choice does not depend on the way in which a wallet looks for it.

The selection ends without an error and keeps no choice exactly when no choice is within the limits
(`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`, in the module
`AllFundsSelection`).

No theorem of this module depends on the preconditions of the request, on a view or on a property of
the size estimate. No definition or theorem of this module names a particular value pool, a
particular input class or a kind of transparent output. -/

namespace InputSelection

namespace AllFundsRequest

/-- The first choice with the greatest residual. The argument `q` is the request, `lists` is the
lists, and `counts` is the choice. The residual is computed with the mode fee as a natural number,
which can exceed `MAX_MONEY`. No field excludes such a fee. When the mode fee of a choice that the
wallet takes exceeds `MAX_MONEY`, the selection ends with an error (`AllFundsRequest.price`), also
when some choice is the first one with the greatest residual. -/
structure IsFirstGreatest (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    Prop extends q.ChoiceWithinLimits lists counts where
  /-- No choice within the limits has a greater residual. -/
  greatest : ∀ other, q.ChoiceWithinLimits lists other →
    q.residualOf (q.candidateOf lists other) ≤ q.residualOf (q.candidateOf lists counts)
  /-- Every other choice within the limits with the same residual comes later in the order of the
  choices for the named input classes. -/
  first : ∀ other, q.ChoiceWithinLimits lists other → other ≠ counts →
    q.residualOf (q.candidateOf lists other) = q.residualOf (q.candidateOf lists counts) →
      CountChoices.Precedes q.classes counts other

variable {q : AllFundsRequest} {lists : SearchLists} {counts : SpendCounts}

/-- At most one choice is the first one with the greatest residual. -/
theorem IsFirstGreatest.unique {other : SpendCounts} (h : q.IsFirstGreatest lists counts)
    (h' : q.IsFirstGreatest lists other) : counts = other := by
  refine Decidable.byContradiction fun hne => ?_
  have heq := Int.le_antisymm (h'.greatest _ h.toChoiceWithinLimits)
    (h.greatest _ h'.toChoiceWithinLimits)
  exact (h.first _ h'.toChoiceWithinLimits (Ne.symm hne) heq.symm).not_symm
    (h'.first _ h.toChoiceWithinLimits hne heq)

/-- The wallet takes every choice with the greatest residual. Let `counts` be a choice within the
limits, and let the residual of every taken choice be at most the residual of `counts`. Then
`counts` is a taken choice. -/
theorem ChoiceWithinLimits.mem_takenChoices (h : q.ChoiceWithinLimits lists counts)
    (hgreatest : ∀ other ∈ q.takenChoices lists,
      q.residualOf (q.candidateOf lists other) ≤ q.residualOf (q.candidateOf lists counts)) :
    counts ∈ q.takenChoices lists := by
  obtain ⟨other, hmem, hle, hzero⟩ := exists_mem_takenChoices h
  rcases SpendCounts.eq_or_exists_lt_of_le hle with heq | ⟨k, hk⟩
  · exact heq ▸ hmem
  · exact absurd (hgreatest other hmem) (Int.not_le.mpr (q.residualOf_candidateOf_lt lists hle hzero
      (choiceWithinLimits_of_mem_takenChoices hmem).le_lengths hk))

/-- The taken choices are in the order of the choices for the named input classes: each one comes
before every one after it. -/
theorem pairwise_takenChoices (q : AllFundsRequest) (lists : SearchLists) :
    (q.takenChoices lists).Pairwise (CountChoices.Precedes q.classes) := by
  refine (CountChoices.pairwise_taken q.withinLimits (q.nodup_populated lists)
    fun k hk => ((mem_populated_iff ..).mp hk).2).imp_of_mem fun {n n'} hn hn' h => ?_
  have hzero : ∀ m ∈ q.takenChoices lists, ∀ k, k ∉ q.populated lists → m k = 0 :=
    fun m hm k hk => Nat.eq_zero_of_not_pos fun hpos =>
      have hm := choiceWithinLimits_of_mem_takenChoices hm
      hk ((mem_populated_iff ..).mpr
        ⟨hm.mem_classes k hpos, Nat.lt_of_lt_of_le hpos (hm.le_lengths k)⟩)
  exact h.of_sublist List.filter_sublist q.nodup_classes (hzero n hn) (hzero n' hn')

/-- The kept choice is the first one with the greatest residual. Let the selection end without an
error, and let it keep the choice `c`. -/
theorem isFirstGreatest_of_select_eq_some {c : PricedChoice}
    (h : q.select lists = .ok (some c)) : q.IsFirstGreatest lists c.counts := by
  obtain ⟨pre, post, hsplit, hresidual, _, _, hgreatest, hless⟩ := select_eq_some h
  have hle : ∀ other, q.ChoiceWithinLimits lists other →
      q.residualOf (q.candidateOf lists other) ≤ c.residual := fun other hother => by
    obtain ⟨_, hc, hle⟩ := select_greatest h hother.hasInput hother.mem_classes hother.le_lengths
      hother.withinLimits
    cases hc
    exact hle
  refine ⟨choiceWithinLimits_of_mem_takenChoices
    (hsplit ▸ List.mem_append_right pre List.mem_cons_self), hresidual ▸ hle, ?_⟩
  intro other hother hne heq
  rw [← hresidual] at heq
  have hmem := hother.mem_takenChoices fun m hm => heq ▸ hgreatest m hm
  have hpairwise := q.pairwise_takenChoices lists
  rw [hsplit] at hmem hpairwise
  rcases List.mem_append.mp hmem with hpre | hrest
  · exact absurd heq (Int.ne_of_lt (hless other hpre))
  · exact (List.pairwise_cons.mp (List.pairwise_append.mp hpairwise).2.1).1 other
      ((List.mem_cons.mp hrest).resolve_left hne)

/-- What the selection keeps.

Hypothesis: the selection ends without an error, with the value `kept`.

Conclusion: `kept` is the priced choice `c` exactly when the counts of `c` are the first choice with
the greatest residual, and `c` has the residual of its candidate. The fee of each choice that the
wallet takes is then available: the hypothesis excludes the error of the fee rule. -/
theorem kept_eq_some_iff_isFirstGreatest {kept : Option PricedChoice}
    (h : q.select lists = .ok kept) (c : PricedChoice) :
    kept = some c ↔ q.IsFirstGreatest lists c.counts ∧
      c.residual = q.residualOf (q.candidateOf lists c.counts) := by
  constructor
  · intro hkept
    rw [hkept] at h
    obtain ⟨_, _, _, hresidual, _⟩ := select_eq_some h
    exact ⟨isFirstGreatest_of_select_eq_some h, hresidual⟩
  · intro ⟨hfirst, hresidual⟩
    obtain ⟨d, hd, _⟩ := select_greatest h hfirst.hasInput hfirst.mem_classes hfirst.le_lengths
      hfirst.withinLimits
    rw [hd] at h ⊢
    obtain ⟨_, _, _, hdresidual, _⟩ := select_eq_some h
    have hcounts := (isFirstGreatest_of_select_eq_some h).unique hfirst
    cases c
    cases d
    dsimp only at hcounts hresidual hdresidual
    rw [hdresidual, hresidual, hcounts]

end AllFundsRequest

end InputSelection
