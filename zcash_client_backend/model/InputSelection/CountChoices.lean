import InputSelection.FunctionUpdate

/-!
# The choices of counts for a list of keys

This module defines the choices of counts for a list of keys with a greatest count for each key
(`CountChoices.choicesFrom`), and the order of these choices (`CountChoices.GreaterFirst`). A key is
an element of a type with decidable equality, for example a value pool. A choice of counts has a
count of at least 1 for each key of the list, and the count 0 for every other key.

The module holds these theorems, for a list of keys without duplicates:

* counts are a choice exactly when the count of each key of the list is from 1 to its greatest
  count, and the count of every other key is 0 (`CountChoices.mem_choicesFrom_iff`);
* of two choices, the one that comes first has the greater count at the first key of the list at
  which they differ (`CountChoices.pairwise_choicesFrom`);
* no choice comes twice (`CountChoices.nodup_choicesFrom`).

No definition or theorem of this module names a particular value pool or a particular input class.
-/

namespace InputSelection

namespace CountChoices

variable {κ : Type} [DecidableEq κ]

/-- The choices of counts for a list of keys. The argument `bounds` holds the greatest count of each
key, and `keys` is the list of keys. The result holds all counts that are from 1 to `bounds y` at
each key `y` of `keys` and 0 at every other key. The result lists them from the greatest down: the
counts of the first key of `keys` from `bounds` of it down to 1, and for each of these counts the
choices for the rest of `keys` in the same order. For the empty list, the result holds the counts 0
alone. -/
def choicesFrom (bounds : κ → Nat) : List κ → List (κ → Nat)
  | [] => [fun _ => 0]
  | y :: rest => (List.range' 1 (bounds y)).reverse.flatMap fun k =>
      (choicesFrom bounds rest).map fun n => Fun.update n y k

/-- The order of the choices for a list of keys. The argument `keys` is the list, and `n` and `n'`
are counts. The proposition is that `n'` has a smaller count than `n` at the first key of `keys` at
which the two differ: `keys` is `pre ++ y :: post`, `n` and `n'` have the same count at each key of
`pre`, and `n' y < n y`. -/
def GreaterFirst (keys : List κ) (n n' : κ → Nat) : Prop :=
  ∃ pre y post, keys = pre ++ y :: post ∧ (∀ z ∈ pre, n z = n' z) ∧ n' y < n y

/-- Counts are a choice for a list of keys without duplicates exactly when the count is from 1 to
`bounds y` at each key `y` of the list, and 0 at every other key. -/
theorem mem_choicesFrom_iff (bounds : κ → Nat) :
    ∀ {keys : List κ}, keys.Nodup → ∀ n : κ → Nat,
      n ∈ choicesFrom bounds keys ↔
        (∀ y ∈ keys, 1 ≤ n y ∧ n y ≤ bounds y) ∧ ∀ y, y ∉ keys → n y = 0
  | [], _, n => by
    rw [choicesFrom, List.mem_singleton]
    constructor
    · intro h
      exact ⟨fun _ hy => absurd hy List.not_mem_nil, fun y _ => by rw [h]⟩
    · intro ⟨_, hzero⟩
      funext y
      exact hzero y List.not_mem_nil
  | y :: rest, hnd, n => by
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    have ih := mem_choicesFrom_iff bounds hrest
    rw [choicesFrom, List.mem_flatMap]
    constructor
    · intro ⟨k, hk, hmem⟩
      rw [List.mem_reverse, List.mem_range'_1] at hk
      obtain ⟨n', hn', hupd⟩ := List.mem_map.mp hmem
      obtain ⟨hin, hout⟩ := (ih n').mp hn'
      rw [← hupd]
      refine ⟨fun z hz => ?_, fun z hz => ?_⟩
      · by_cases hzy : z = y
        · rw [hzy, Fun.update_self]
          omega
        · rw [Fun.update_of_ne hzy]
          exact hin z ((List.mem_cons.mp hz).resolve_left hzy)
      · have hzy : z ≠ y := fun h => hz (h ▸ List.mem_cons_self)
        rw [Fun.update_of_ne hzy]
        exact hout z fun h => hz (List.mem_cons_of_mem y h)
    · intro ⟨hin, hout⟩
      have hyk := hin y List.mem_cons_self
      refine ⟨n y, ?_, ?_⟩
      · rw [List.mem_reverse, List.mem_range'_1]
        omega
      · refine List.mem_map.mpr ⟨Fun.update n y 0, (ih _).mpr ⟨fun z hz => ?_, fun z hz => ?_⟩,
          (Fun.update_update n y 0 (n y)).trans (Fun.update_eq_self n y)⟩
        · have hzy : z ≠ y := fun h => hy (h ▸ hz)
          rw [Fun.update_of_ne hzy]
          exact hin z (List.mem_cons_of_mem y hz)
        · by_cases hzy : z = y
          · rw [hzy, Fun.update_self]
          · rw [Fun.update_of_ne hzy]
            exact hout z fun h => (List.mem_cons.mp h).elim hzy hz

/-- The choices for a list of keys without duplicates come from the greatest down: of two choices,
the one that comes first has the greater count at the first key of the list at which they differ.
-/
theorem pairwise_choicesFrom (bounds : κ → Nat) :
    ∀ {keys : List κ}, keys.Nodup →
      (choicesFrom bounds keys).Pairwise (GreaterFirst keys)
  | [], _ => List.pairwise_singleton _ _
  | y :: rest, hnd => by
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    have ih := pairwise_choicesFrom bounds hrest
    rw [choicesFrom, List.pairwise_flatMap, List.pairwise_reverse]
    constructor
    · intro k _
      rw [List.pairwise_map]
      refine ih.imp fun {n n'} ⟨pre, z, post, hsplit, hpre, hlt⟩ => ?_
      have hzy : z ≠ y := fun h => hy (by
        rw [← h, hsplit]
        exact List.mem_append_right _ List.mem_cons_self)
      refine ⟨y :: pre, z, post, by rw [hsplit]; rfl, fun w hw => ?_, ?_⟩
      · cases List.mem_cons.mp hw with
        | inl hwy => rw [hwy, Fun.update_self, Fun.update_self]
        | inr hwpre =>
          have hwy : w ≠ y := fun h => hy (by
            rw [← h, hsplit]
            exact List.mem_append_left _ hwpre)
          rw [Fun.update_of_ne hwy, Fun.update_of_ne hwy]
          exact hpre w hwpre
      · rw [Fun.update_of_ne hzy, Fun.update_of_ne hzy]
        exact hlt
    · refine (List.pairwise_lt_range' (s := 1) (n := bounds y)).imp fun {k k'} hkk' => ?_
      intro n hn n' hn'
      obtain ⟨m, _, hm⟩ := List.mem_map.mp hn
      obtain ⟨m', _, hm'⟩ := List.mem_map.mp hn'
      refine ⟨[], y, rest, rfl, fun _ h => absurd h List.not_mem_nil, ?_⟩
      rw [← hm, ← hm', Fun.update_self, Fun.update_self]
      exact hkk'

/-- The choices for a list of keys without duplicates hold no choice twice. -/
theorem nodup_choicesFrom (bounds : κ → Nat) {keys : List κ} (hnd : keys.Nodup) :
    (choicesFrom bounds keys).Nodup :=
  (pairwise_choicesFrom bounds hnd).imp fun {n n'} ⟨_, y, _, _, _, hlt⟩ heq => by
    rw [heq] at hlt
    exact Nat.lt_irrefl _ hlt

end CountChoices

end InputSelection
