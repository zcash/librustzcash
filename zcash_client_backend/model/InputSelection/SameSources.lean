import InputSelection.FunctionUpdate

/-!
# Counts with the same sources

Counts are a function from a type of keys to the natural numbers. The spend counts are counts on the
input classes, and the choices of a selection are counts on a list of keys. A source of counts is a
key with a positive count.

This module defines when two counts have the same sources (`SameSources`), and when counts are at
most others with the same sources (`LeSameSources`). For two transactions, `LeSameSources` holds
when the second has the inputs of the first or more, and no new source class. Within one attempt,
the source classes are fixed. A comparison of two transactions with the hypothesis `LeSameSources`
is for this case alone. With the first input of a class, the class is a new source class. With that
input, a builder can stop adding dummy outputs to the bundle of another value pool, and some numbers
of the transaction can then fall. The transparent input bytes do not fall
(`LayoutContext.totalInputBytes_layout_le`).

The module holds these theorems: counts that are at most others have the same sources when each
source of the greater counts is a source of the smaller ones (`LeSameSources.of_le`); the relation
is reflexive (`LeSameSources.refl`); and it holds for a greater count of one key with a positive
count (`LeSameSources.update`).

No definition or theorem of this module names a particular value pool or a particular input class.
-/

namespace InputSelection

/-- Two counts have the same sources. The arguments `n` and `n'` are the counts. The proposition is
that, for every key `k`, the count `n k` is positive exactly when the count `n' k` is. For spend
counts, the two sets of inputs have the same source classes. -/
def SameSources {κ : Type} (n n' : κ → Nat) : Prop :=
  ∀ k, 0 < n k ↔ 0 < n' k

/-- Counts that are at most others, with the same sources. The arguments `n` and `n'` are the
counts. -/
structure LeSameSources {κ : Type} (n n' : κ → Nat) : Prop where
  /-- Each count of `n` is at most the count of `n'` of the same key. -/
  le : ∀ k, n k ≤ n' k
  /-- The two counts have the same sources. -/
  sameSources : SameSources n n'

/-- Counts that are at most others have the same sources when each source of the greater counts is a
source of the smaller ones: let `n k ≤ n' k` for every key `k`, and let `0 < n' k` imply `0 < n k`.
Then `LeSameSources n n'` holds. -/
theorem LeSameSources.of_le {κ : Type} {n n' : κ → Nat} (hle : ∀ k, n k ≤ n' k)
    (hpos : ∀ k, 0 < n' k → 0 < n k) : LeSameSources n n' :=
  ⟨hle, fun k => ⟨fun h => Nat.lt_of_lt_of_le h (hle k), hpos k⟩⟩

/-- Counts are at most themselves, with the same sources. -/
theorem LeSameSources.refl {κ : Type} (n : κ → Nat) : LeSameSources n n :=
  .of_le (fun _ => Nat.le_refl _) fun _ h => h

/-- A greater count of one key. Let `0 < i` and `i ≤ j`. Then the counts `f` with the count `i` of
the key `x` are at most `f` with the count `j` of `x`, with the same sources. -/
theorem LeSameSources.update {κ : Type} [DecidableEq κ] {i j : Nat} (hpos : 0 < i) (hij : i ≤ j)
    (f : κ → Nat) (x : κ) : LeSameSources (Fun.update f x i) (Fun.update f x j) := by
  refine .of_le (fun k => ?_) fun k h => ?_ <;> by_cases hk : k = x
  · rw [hk, Fun.update_self, Fun.update_self]
    exact hij
  · rw [Fun.update_of_ne hk, Fun.update_of_ne hk]
    exact Nat.le_refl _
  · rw [hk, Fun.update_self]
    exact hpos
  · rw [Fun.update_of_ne hk] at h ⊢
    exact h

end InputSelection
