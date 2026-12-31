/-!
# Searches over the counts from a bound downward

This module defines two searches over the counts from a bound down to 1. The function
`DownwardSearch.firstSome` returns the first count, from the bound downward, for which a function
returns a value. The function `DownwardSearch.greatest` returns the greatest count up to a bound
that satisfies a predicate, and 0 when no count from 1 to the bound satisfies it. Both are defined
by structural recursion on the bound, so `decide` can evaluate them.

Core Lean has the same searches as compositions: `List.findSome?` and `List.find?` over the counts
`(List.range' 1 n).reverse`. The bridge theorems `DownwardSearch.firstSome_eq_findSome?` and
`DownwardSearch.greatest_eq_find?` state the equality. This module holds the characterizations of
the values of the two searches by the counts, which the theorems about free inputs use.

The module holds these theorems:

* the value of `firstSome` for each bound (`DownwardSearch.firstSome_zero`,
  `DownwardSearch.firstSome_succ_of_some`, `DownwardSearch.firstSome_succ_of_none`), and the
  conditions of each value (`DownwardSearch.firstSome_eq_some_iff`,
  `DownwardSearch.firstSome_eq_none_iff`); the search depends on its function only at the counts
  from 1 to the bound (`DownwardSearch.firstSome_congr`);
* `greatest` is at most the bound, satisfies the predicate when it is positive or when 0 satisfies
  the predicate, and no greater count up to the bound satisfies the predicate
  (`DownwardSearch.greatest_le`, `DownwardSearch.greatest_spec_of_pos`,
  `DownwardSearch.greatest_spec`, `DownwardSearch.eq_false_of_greatest_lt`);
* the two searches are `List.findSome?` and `List.find?` over the counts from the bound down to 1
  (`DownwardSearch.firstSome_eq_findSome?`, `DownwardSearch.greatest_eq_find?`);
* for a predicate that holds at every positive count below a count at which it holds, the counts
  from 1 to the bound that satisfy the predicate are the counts from 1 to `greatest`; the same holds
  from 0 for a predicate that holds at 0 (`DownwardSearch.eq_true_iff_le_greatest`). -/

namespace InputSelection.DownwardSearch

/-! ## The first count from a bound downward with a value -/

/-- The first count from `n` down to 1 for which `f` returns a value. The argument `f` gives an
optional value for each count, and `n` is the bound. The result is `some (j, x)` for the greatest
count `j` from 1 to `n` with `f j = some x`, and `none` when `f` returns `none` for every count
from 1 to `n`. -/
def firstSome {α : Type} (f : Nat → Option α) : Nat → Option (Nat × α)
  | 0 => none
  | n + 1 =>
    match f (n + 1) with
    | some x => some (n + 1, x)
    | none => firstSome f n

variable {α : Type} {f : Nat → Option α}

/-- With the bound 0, the search returns `none`. -/
theorem firstSome_zero (f : Nat → Option α) : firstSome f 0 = none :=
  rfl

/-- If `f` returns `x` at `n + 1`, the search with the bound `n + 1` returns `some (n + 1, x)`. -/
theorem firstSome_succ_of_some {n : Nat} {x : α} (h : f (n + 1) = some x) :
    firstSome f (n + 1) = some (n + 1, x) := by
  rw [firstSome, h]

/-- If `f` returns `none` at `n + 1`, the search with the bound `n + 1` is the search with the
bound `n`. -/
theorem firstSome_succ_of_none {n : Nat} (h : f (n + 1) = none) :
    firstSome f (n + 1) = firstSome f n := by
  rw [firstSome, h]

/-- The search depends on `f` only at the counts from 1 to `n`. If `f` and `g` agree at every count
from 1 to `n`, the two searches with the bound `n` are equal. -/
theorem firstSome_congr {f g : Nat → Option α} :
    ∀ n, (∀ i, 1 ≤ i → i ≤ n → f i = g i) → firstSome f n = firstSome g n
  | 0, _ => rfl
  | n + 1, h => by
    have hn : f (n + 1) = g (n + 1) := h (n + 1) (Nat.succ_pos n) (Nat.le_refl _)
    have hrest := firstSome_congr n fun i h1 h2 => h i h1 (Nat.le_succ_of_le h2)
    cases hf : f (n + 1) with
    | some x =>
      rw [firstSome_succ_of_some hf, firstSome_succ_of_some (hn ▸ hf)]
    | none =>
      rw [firstSome_succ_of_none hf, firstSome_succ_of_none (hn ▸ hf), hrest]

/-- The search returns `none` exactly when `f` returns `none` for every count from 1 to `n`. -/
theorem firstSome_eq_none_iff (f : Nat → Option α) :
    ∀ n, firstSome f n = none ↔ ∀ i, 1 ≤ i → i ≤ n → f i = none
  | 0 => ⟨fun _ i h1 h2 => absurd (Nat.lt_of_lt_of_le h1 h2) (Nat.lt_irrefl 0), fun _ => rfl⟩
  | n + 1 => by
    cases hf : f (n + 1) with
    | some x =>
      rw [firstSome_succ_of_some hf]
      refine ⟨fun h => (nomatch h), fun h => ?_⟩
      rw [h (n + 1) (Nat.succ_pos n) (Nat.le_refl _)] at hf
      nomatch hf
    | none =>
      rw [firstSome_succ_of_none hf, firstSome_eq_none_iff f n]
      constructor
      · intro h i h1 h2
        by_cases hi : i = n + 1
        · rw [hi]
          exact hf
        · exact h i h1 (by omega)
      · intro h i h1 h2
        exact h i h1 (by omega)

/-- The search returns `some (j, x)` exactly when `j` is a count from 1 to `n`, `f` returns `x` at
`j`, and `f` returns `none` for every count above `j` up to `n`. -/
theorem firstSome_eq_some_iff (f : Nat → Option α) :
    ∀ (n j : Nat) (x : α), firstSome f n = some (j, x) ↔
      1 ≤ j ∧ j ≤ n ∧ f j = some x ∧ ∀ i, j < i → i ≤ n → f i = none
  | 0, j, x => ⟨fun h => (nomatch h), fun ⟨h1, h2, _⟩ => absurd (Nat.lt_of_lt_of_le h1 h2)
      (Nat.lt_irrefl 0)⟩
  | n + 1, j, x => by
    cases hf : f (n + 1) with
    | some y =>
      rw [firstSome_succ_of_some hf]
      constructor
      · intro h
        obtain ⟨hj, hx⟩ := Prod.mk.inj (Option.some.inj h)
        rw [← hj, ← hx]
        exact ⟨Nat.succ_pos n, Nat.le_refl _, hf, fun i h1 h2 => absurd h2 (by omega)⟩
      · intro ⟨_, hjn, hfj, habove⟩
        by_cases hj : j = n + 1
        · rw [hj, hf] at hfj
          rw [hj, Option.some.inj hfj]
        · rw [habove (n + 1) (by omega) (Nat.le_refl _)] at hf
          nomatch hf
    | none =>
      rw [firstSome_succ_of_none hf, firstSome_eq_some_iff f n j x]
      constructor
      · intro ⟨h1, h2, hfj, habove⟩
        refine ⟨h1, Nat.le_succ_of_le h2, hfj, fun i hi1 hi2 => ?_⟩
        by_cases hi : i = n + 1
        · rw [hi]
          exact hf
        · exact habove i hi1 (by omega)
      · intro ⟨h1, h2, hfj, habove⟩
        have hjn : j ≠ n + 1 := fun hj => by
          rw [hj, hf] at hfj
          nomatch hfj
        exact ⟨h1, by omega, hfj, fun i hi1 hi2 => habove i hi1 (by omega)⟩

/-! ## The greatest count up to a bound with a property -/

/-- The greatest count up to a bound that satisfies a predicate. The argument `P` is the predicate,
and `n` is the bound. The result is the greatest count `j` from 1 to `n` with `P j = true`, and 0
when no count from 1 to `n` satisfies `P`. It is the first count of `firstSome` for the function
`Option.guard P`, which returns `some j` for a count `j` with `P j = true` and `none` otherwise. -/
def greatest (P : Nat → Bool) (n : Nat) : Nat :=
  match firstSome (Option.guard P) n with
  | some (j, _) => j
  | none => 0

variable {P : Nat → Bool} {n : Nat}

/-- The value of `greatest` from a value `some (j, u)` of the search. -/
theorem greatest_of_firstSome_eq_some {j u : Nat}
    (h : firstSome (Option.guard P) n = some (j, u)) : greatest P n = j := by
  rw [greatest, h]

/-- The value of `greatest` from the value `none` of the search. -/
theorem greatest_of_firstSome_eq_none (h : firstSome (Option.guard P) n = none) :
    greatest P n = 0 := by
  rw [greatest, h]

/-- The greatest count up to `n` with the property is at most `n`. -/
theorem greatest_le (P : Nat → Bool) (n : Nat) : greatest P n ≤ n := by
  cases h : firstSome (Option.guard P) n with
  | none =>
    rw [greatest_of_firstSome_eq_none h]
    exact Nat.zero_le n
  | some r =>
    obtain ⟨j, u⟩ := r
    obtain ⟨_, hjn, _⟩ := (firstSome_eq_some_iff _ n j u).mp h
    rw [greatest_of_firstSome_eq_some h]
    exact hjn

/-- If `greatest P n` is positive, then `P` holds at `greatest P n`. -/
theorem greatest_spec_of_pos (hpos : 0 < greatest P n) : P (greatest P n) = true := by
  cases h : firstSome (Option.guard P) n with
  | none =>
    rw [greatest_of_firstSome_eq_none h] at hpos
    exact absurd hpos (Nat.lt_irrefl 0)
  | some r =>
    obtain ⟨j, u⟩ := r
    obtain ⟨_, _, hfj, _⟩ := (firstSome_eq_some_iff _ n j u).mp h
    rw [greatest_of_firstSome_eq_some h]
    exact (Option.guard_eq_some_iff.mp hfj).2

/-- If `P 0 = true`, then `P` holds at the greatest count up to `n` with the property. -/
theorem greatest_spec (h0 : P 0 = true) (n : Nat) : P (greatest P n) = true := by
  cases Nat.eq_zero_or_pos (greatest P n) with
  | inl hz =>
    rw [hz]
    exact h0
  | inr hpos => exact greatest_spec_of_pos hpos

/-- No count above `greatest P n` up to `n` satisfies `P`. -/
theorem eq_false_of_greatest_lt {i : Nat} (hlt : greatest P n < i) (hle : i ≤ n) :
    P i = false := by
  cases h : firstSome (Option.guard P) n with
  | none =>
    rw [greatest_of_firstSome_eq_none h] at hlt
    exact Option.guard_eq_none_iff.mp ((firstSome_eq_none_iff _ n).mp h i hlt hle)
  | some r =>
    obtain ⟨j, u⟩ := r
    obtain ⟨_, _, _, habove⟩ := (firstSome_eq_some_iff _ n j u).mp h
    rw [greatest_of_firstSome_eq_some h] at hlt
    exact Option.guard_eq_none_iff.mp (habove i hlt hle)

/-- The counts with the property form an initial segment. Let `P` hold at every positive count below
a count at which it holds. Then a count `j` up to `n` satisfies `P` exactly when `j` is at most
`greatest P n`. For the count 0, let `P 0 = true`: the search does not evaluate `P` at 0. -/
theorem eq_true_iff_le_greatest (hdown : ∀ i j, 1 ≤ i → i ≤ j → P j = true → P i = true) {j : Nat}
    (h0 : j = 0 → P 0 = true) (hj : j ≤ n) : P j = true ↔ j ≤ greatest P n := by
  constructor
  · intro hP
    apply Nat.le_of_not_lt
    intro hlt
    rw [eq_false_of_greatest_lt hlt hj] at hP
    nomatch hP
  · intro hle
    cases Nat.eq_zero_or_pos j with
    | inl hz =>
      rw [hz]
      exact h0 hz
    | inr hpos =>
      exact hdown j (greatest P n) hpos hle (greatest_spec_of_pos (Nat.lt_of_lt_of_le hpos hle))

/-! ## The searches of core Lean -/

/-- `firstSome` is `List.findSome?` over the counts from the bound down to 1. For every function
`f` and bound `n`, `firstSome f n` is `(List.range' 1 n).reverse.findSome?` of the function that
returns `some (j, x)` for `f j = some x`. -/
theorem firstSome_eq_findSome? {α : Type} (f : Nat → Option α) :
    ∀ n, firstSome f n = (List.range' 1 n).reverse.findSome? fun j => (f j).map (j, ·)
  | 0 => rfl
  | n + 1 => by
    rw [List.range'_concat, List.reverse_append, List.reverse_singleton, List.singleton_append,
      List.findSome?_cons, ← firstSome_eq_findSome? f n, show 1 + 1 * n = n + 1 by omega]
    cases h : f (n + 1) with
    | none => rw [firstSome_succ_of_none h, Option.map_none]
    | some x => rw [firstSome_succ_of_some h, Option.map_some]

/-- `greatest` is `List.find?` over the counts from the bound down to 1, with 0 when no count is
found: `greatest P n = ((List.range' 1 n).reverse.find? P).getD 0`. -/
theorem greatest_eq_find? (P : Nat → Bool) :
    ∀ n, greatest P n = ((List.range' 1 n).reverse.find? P).getD 0
  | 0 => rfl
  | n + 1 => by
    rw [List.range'_concat, List.reverse_append, List.reverse_singleton, List.singleton_append,
      List.find?_cons, show 1 + 1 * n = n + 1 by omega]
    cases hP : P (n + 1) with
    | true =>
      rw [greatest_of_firstSome_eq_some (firstSome_succ_of_some (Option.guard_pos hP))]
      rfl
    | false =>
      rw [greatest, firstSome_succ_of_none (Option.guard_eq_none_iff.mpr hP), ← greatest,
        greatest_eq_find? P n]

end InputSelection.DownwardSearch
