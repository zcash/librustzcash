import InputSelection.TakenChoices

/-!
# The order of the choices of counts

This module defines the order in which the wallet goes through choices of counts for a list of keys
(`CountChoices.Precedes`). In this order, the sources of two choices come first: the keys with a
positive count (`CountChoices.sources`). When the sources differ, the choice that has an input at
the first key at which they differ comes first. When the sources are the same, the choice with the
greater count at the first key at which the counts differ comes first. In an all-funds request, the
keys are the named input classes.

The sources come before the counts for all keys together. So a choice with one input of each of two
keys comes before a choice with two inputs of the first key alone.

The module holds these theorems:

* the order is a strict order (`CountChoices.not_precedes_self`, `CountChoices.Precedes.trans`,
  `CountChoices.Precedes.not_symm`), and of two different choices with inputs of the keys alone, one
  comes before the other (`CountChoices.precedes_or_precedes_of_ne`). It is decidable;
* the order for a list of keys is the order for a longer list, for choices with inputs of the
  shorter list alone (`CountChoices.Precedes.of_sublist`);
* the choices that the wallet takes from all sets of sources are in this order
  (`CountChoices.pairwise_taken`).

No definition or theorem of this module names a particular value pool or a particular input class.
-/

namespace InputSelection

namespace CountChoices

variable {κ : Type}

/-! ## The order -/

/-- The order of the choices of counts. The argument `keys` is the list of keys, and `n` and `n'`
are the choices. The proposition is that one of two cases holds. The sources of `n` have the first
key at which the sources of the two differ (`CountChoices.HasFirst`). Or the two have the same
sources, and `n` has the greater count at the first key at which the two differ
(`CountChoices.GreaterFirst`). -/
def Precedes (keys : List κ) (n n' : κ → Nat) : Prop :=
  HasFirst keys (sources keys n) (sources keys n') ∨
    sources keys n = sources keys n' ∧ GreaterFirst keys n n'

/-- Whether a choice has an input of each key, as a count. The argument `n` is the choice. The
result is 1 at a key with a positive count, and 0 at every other key. -/
def presence (n : κ → Nat) : κ → Nat :=
  fun k => min (n k) 1

variable {keys : List κ} {n n' : κ → Nat}

/-- A set of sources has the first key at which it differs from another exactly when the choices
with these sources have that order by `CountChoices.presence`. Let the choice `n` have a positive
count at exactly the keys of `keys` that are in `S`, and let `n'` have one at exactly those that are
in `S'`. Then `HasFirst keys S S'` holds exactly when `presence n` is greater than `presence n'` at
the first key at which the two differ. -/
theorem hasFirst_iff_greaterFirst_presence {S S' : List κ} (hS : ∀ k ∈ keys, 0 < n k ↔ k ∈ S)
    (hS' : ∀ k ∈ keys, 0 < n' k ↔ k ∈ S') :
    HasFirst keys S S' ↔ GreaterFirst keys (presence n) (presence n') := by
  refine exists_congr fun pre => exists_congr fun k => exists_congr fun post =>
    and_congr_right fun hkeys => and_congr ?_ ?_
  · refine forall_congr' fun j => forall_congr' fun hj => ?_
    have hmem : j ∈ keys := hkeys ▸ List.mem_append_left _ hj
    rw [← hS j hmem, ← hS' j hmem]
    unfold presence
    omega
  · have hmem : k ∈ keys := hkeys ▸ List.mem_append_right _ List.mem_cons_self
    rw [← hS k hmem, ← hS' k hmem]
    unfold presence
    omega

/-- Two choices have the same sources exactly when they have the same `CountChoices.presence` at
each key of the list. -/
theorem sources_eq_iff : sources keys n = sources keys n' ↔
    ∀ k ∈ keys, presence n k = presence n' k := by
  constructor
  · intro h k hk
    have hiff : 0 < n k ↔ 0 < n' k := by
      have hmem : k ∈ sources keys n ↔ k ∈ sources keys n' := h ▸ Iff.rfl
      rwa [mem_sources_iff, mem_sources_iff, and_iff_right hk, and_iff_right hk] at hmem
    unfold presence
    omega
  · intro h
    refine List.filter_congr fun k hk => decide_eq_decide.mpr ?_
    have hk := h k hk
    unfold presence at hk
    omega

/-- The order by two comparisons of counts. The choice `n` comes before `n'` exactly when
`presence n` is greater than `presence n'` at the first key at which the two differ, or the two have
the same `CountChoices.presence` at each key of the list and `n` is greater than `n'` at the first
key at which the choices differ. -/
theorem precedes_iff : Precedes keys n n' ↔ GreaterFirst keys (presence n) (presence n') ∨
    (∀ k ∈ keys, presence n k = presence n' k) ∧ GreaterFirst keys n n' := by
  have hmem : ∀ (m : κ → Nat), ∀ k ∈ keys, 0 < m k ↔ k ∈ sources keys m := fun m k hk => by
    rw [mem_sources_iff, and_iff_right hk]
  unfold Precedes
  rw [hasFirst_iff_greaterFirst_presence (hmem n) (hmem n'), sources_eq_iff]

/-- `Precedes` is decidable. -/
instance (keys : List κ) (n n' : κ → Nat) : Decidable (Precedes keys n n') :=
  decidable_of_iff _ precedes_iff.symm

/-! ## The laws of the order -/

/-- No choice comes before itself. -/
theorem not_precedes_self (keys : List κ) (n : κ → Nat) : ¬ Precedes keys n n := fun h =>
  (precedes_iff.mp h).elim (not_greaterFirst_self _ _) fun h => not_greaterFirst_self _ _ h.2

/-- The order is transitive: if `n` comes before `n'` and `n'` before `n''`, then `n` comes before
`n''`. -/
theorem Precedes.trans {n'' : κ → Nat} (h : Precedes keys n n') (h' : Precedes keys n' n'') :
    Precedes keys n n'' := by
  rw [precedes_iff] at h h' ⊢
  rcases h with h | ⟨heq, h⟩ <;> rcases h' with h' | ⟨heq', h'⟩
  · exact Or.inl (h.trans h')
  · exact Or.inl (h.congr (fun _ _ => rfl) heq')
  · exact Or.inl (h'.congr (fun k hk => (heq k hk).symm) fun _ _ => rfl)
  · exact Or.inr ⟨fun k hk => (heq k hk).trans (heq' k hk), h.trans h'⟩

/-- Of two choices, at most one comes before the other. -/
theorem Precedes.not_symm (h : Precedes keys n n') : ¬ Precedes keys n' n := fun h' =>
  not_precedes_self keys n (h.trans h')

/-- Of two different choices with inputs of the keys alone, one comes before the other. Let `n` and
`n'` have the count 0 at every key that is not in the list, and let them differ. Then `n` comes
before `n'`, or `n'` before `n`. -/
theorem precedes_or_precedes_of_ne [DecidableEq κ] (hn : ∀ k, k ∉ keys → n k = 0)
    (hn' : ∀ k, k ∉ keys → n' k = 0) (hne : n ≠ n') :
    Precedes keys n n' ∨ Precedes keys n' n := by
  rw [precedes_iff, precedes_iff]
  rcases greaterFirst_or_greaterFirst_or_eq keys (presence n) (presence n') with h | h | heq
  · exact Or.inl (Or.inl h)
  · exact Or.inr (Or.inl h)
  · rcases greaterFirst_or_greaterFirst_or_eq keys n n' with h | h | hcounts
    · exact Or.inl (Or.inr ⟨heq, h⟩)
    · exact Or.inr (Or.inr ⟨fun k hk => (heq k hk).symm, h⟩)
    · refine absurd (funext fun k => ?_) hne
      by_cases hk : k ∈ keys
      · exact hcounts k hk
      · rw [hn k hk, hn' k hk]

/-- The order for a longer list of keys. Let `keys` be a sublist of `keys'`, which has no duplicate,
and let `n` and `n'` have the count 0 at every key that is not in `keys`. If `n` comes before `n'`
for `keys`, then it does so for `keys'`. -/
theorem Precedes.of_sublist [DecidableEq κ] {keys' : List κ} (h : Precedes keys n n')
    (hsub : keys.Sublist keys') (hnd : keys'.Nodup) (hn : ∀ k, k ∉ keys → n k = 0)
    (hn' : ∀ k, k ∉ keys → n' k = 0) :
    Precedes keys' n n' := by
  have hout : ∀ k, k ∉ keys → n k = n' k := fun k hk => (hn k hk).trans (hn' k hk).symm
  have hpresence : ∀ k, k ∉ keys → presence n k = presence n' k := fun k hk => by
    unfold presence
    rw [hout k hk]
  rw [precedes_iff] at h ⊢
  refine h.imp (fun h => h.of_sublist hsub hnd hpresence) fun ⟨heq, h⟩ =>
    ⟨fun k _ => ?_, h.of_sublist hsub hnd hout⟩
  by_cases hk : k ∈ keys
  · exact heq k hk
  · exact hpresence k hk

/-! ## The taken choices -/

/-- The choices that the wallet takes are in the order. Let the list of keys have no duplicate, and
let the greatest count of each key of the list be positive. Then each choice of
`taken test bounds keys` comes before every choice after it. -/
theorem pairwise_taken [DecidableEq κ] (test : (κ → Nat) → Bool) {bounds : κ → Nat}
    (hnd : keys.Nodup) (hbounds : ∀ k ∈ keys, 0 < bounds k) :
    (taken test bounds keys).Pairwise (Precedes keys) := by
  have hpos : ∀ S ∈ sourceSets keys, ∀ n ∈ takenFrom test bounds S, ∀ k, 0 < n k ↔ k ∈ S :=
    fun S hS n hn =>
      have ⟨hsub, hne⟩ := mem_sourceSets_iff.mp hS
      (of_mem_takenFrom (hsub.nodup hnd) hne (fun k hk => hbounds k (hsub.subset hk)) hn).2.1
  unfold taken
  refine List.pairwise_flatMap.mpr ⟨fun S hS => ?_,
    (pairwise_sourceSets hnd).imp_of_mem fun {S S'} hS hS' hfirst n hn n' hn' => ?_⟩
  · have hsub := (mem_sourceSets_iff.mp hS).1
    refine (pairwise_takenFrom (hsub.nodup hnd)).imp_of_mem fun {n n'} hn hn' h => ?_
    have hiff := fun k => (hpos S hS n hn k).trans (hpos S hS n' hn' k).symm
    refine precedes_iff.mpr (Or.inr ⟨fun k _ => ?_, h.of_sublist hsub hnd fun k hk => ?_⟩)
    · have := hiff k
      unfold presence
      omega
    · have hzero := mt (hpos S hS n hn k).mp hk
      have hzero' := mt (hpos S hS n' hn' k).mp hk
      omega
  · exact precedes_iff.mpr (Or.inl ((hasFirst_iff_greaterFirst_presence
      (fun k _ => hpos S hS n hn k) fun k _ => hpos S' hS' n' hn' k).mp hfirst))

end CountChoices

end InputSelection
