/-!
# The sum of a function over a list

This module holds lemmas about the sum of a function over a list, which the model of notes uses: the
sum over a list without duplicates is at most the sum over a list that holds its elements; the first
elements of a list ordered by the function from the greatest value have the greatest sum among as
many distinct elements of the list; and two such lists that are permutations of each other have the
same values in the same order. Core Lean has no equivalent of these items.
-/

/-! ## The sum of a function over a list -/

namespace InputSelection.ListSum

/-- Let `f` be positive at every element of the list `l`. Then the sum of `f` over `l` is 0
exactly when `l` is empty. -/
theorem sum_map_eq_zero_iff {α : Type} {f : α → Nat} {l : List α}
    (hpos : ∀ a ∈ l, 0 < f a) : (l.map f).sum = 0 ↔ l = [] := by
  cases l with
  | nil => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | cons a rest =>
    have ha := hpos a List.mem_cons_self
    rw [List.map_cons, List.sum_cons]
    constructor
    · intro h
      omega
    · intro h
      exact absurd h (List.cons_ne_nil a rest)

/-- Let the list `s` have no duplicates, and let every element of `s` be an element of the
list `l`. Then the sum of `f` over `s` is at most the sum of `f` over `l`. -/
theorem sum_map_le_of_nodup_of_subset {α : Type} [DecidableEq α] (f : α → Nat) :
    ∀ {s l : List α}, s.Nodup → (∀ a ∈ s, a ∈ l) → (s.map f).sum ≤ (l.map f).sum
  | s, [], _, hsub => by
    cases s with
    | nil => exact Nat.le_refl _
    | cons a _ => exact absurd (hsub a List.mem_cons_self) List.not_mem_nil
  | s, h :: t, hnd, hsub => by
    rw [List.map_cons, List.sum_cons]
    by_cases hh : h ∈ s
    · have hperm := List.perm_cons_erase hh
      have hsub' : ∀ a ∈ s.erase h, a ∈ t := by
        intro a ha
        obtain ⟨hne, has⟩ := (List.Nodup.mem_erase_iff hnd).mp ha
        cases List.mem_cons.mp (hsub a has) with
        | inl heq => exact absurd heq hne
        | inr ht => exact ht
      have ih := sum_map_le_of_nodup_of_subset f (List.Nodup.erase h hnd) hsub'
      rw [(hperm.map f).sum_nat, List.map_cons, List.sum_cons]
      omega
    · have hsub' : ∀ a ∈ s, a ∈ t := by
        intro a ha
        cases List.mem_cons.mp (hsub a ha) with
        | inl heq =>
          rw [heq] at ha
          exact absurd ha hh
        | inr ht => exact ht
      have ih := sum_map_le_of_nodup_of_subset f hnd hsub'
      omega

/-- The first elements of an ordered list have the greatest sum. Let the list `a` be
ordered by `f` from the greatest value: `f y ≤ f x` whenever `x` comes before `y` in `a`.
Let the list `s` have no duplicates, and let every element of `s` be an element of `a`.
Then the sum of `f` over `s` is at most the sum of `f` over the first `s.length` elements
of `a`. -/
theorem sum_map_le_sum_map_take {α : Type} [DecidableEq α] {f : α → Nat} :
    ∀ {a s : List α}, a.Pairwise (fun x y => f y ≤ f x) → s.Nodup →
      (∀ y ∈ s, y ∈ a) → (s.map f).sum ≤ ((a.take s.length).map f).sum
  | [], s, _, _, hsub => by
    cases s with
    | nil => exact Nat.le_refl _
    | cons y _ => exact absurd (hsub y List.mem_cons_self) List.not_mem_nil
  | h :: t, s, hord, hnd, hsub => by
    obtain ⟨hmax, hord'⟩ := List.pairwise_cons.mp hord
    by_cases hh : h ∈ s
    · have hperm := List.perm_cons_erase hh
      have hlen : s.length = (s.erase h).length + 1 := by
        rw [hperm.length_eq, List.length_cons]
      have hsub' : ∀ y ∈ s.erase h, y ∈ t := by
        intro y hy
        obtain ⟨hne, hys⟩ := (List.Nodup.mem_erase_iff hnd).mp hy
        cases List.mem_cons.mp (hsub y hys) with
        | inl heq => exact absurd heq hne
        | inr ht => exact ht
      have ih := sum_map_le_sum_map_take hord' (List.Nodup.erase h hnd) hsub'
      rw [(hperm.map f).sum_nat, hlen, List.take_succ_cons, List.map_cons, List.map_cons,
        List.sum_cons, List.sum_cons]
      omega
    · cases s with
      | nil => exact Nat.zero_le _
      | cons y ys =>
        have hmem : ∀ z ∈ y :: ys, z ∈ t := by
          intro z hz
          cases List.mem_cons.mp (hsub z hz) with
          | inl heq =>
            rw [heq] at hz
            exact absurd hz hh
          | inr ht => exact ht
        have hfy := hmax y (hmem y List.mem_cons_self)
        obtain ⟨_, hnd'⟩ := List.nodup_cons.mp hnd
        have ih := sum_map_le_sum_map_take hord' hnd'
          (fun z hz => hmem z (List.mem_cons_of_mem y hz))
        rw [List.length_cons, List.take_succ_cons, List.map_cons, List.map_cons, List.sum_cons,
          List.sum_cons]
        omega

/-- Two lists that are permutations of each other, and that are both ordered by `f` from the
greatest value, have the same values of `f` in the same order. The arguments `a` and `b`
are the lists. The hypotheses are `a.Perm b`, and `f y ≤ f x` whenever `x` comes before `y`
in `a`, and also in `b`. The conclusion is `a.map f = b.map f`. -/
theorem map_eq_of_perm_of_pairwise {α : Type} {f : α → Nat} {a b : List α} (hperm : a.Perm b)
    (ha : a.Pairwise (fun x y => f y ≤ f x)) (hb : b.Pairwise (fun x y => f y ≤ f x)) :
    a.map f = b.map f :=
  List.Perm.eq_of_pairwise (le := fun x y : Nat => y ≤ x)
    (fun _ _ _ _ hxy hyx => Nat.le_antisymm hyx hxy) (List.pairwise_map.mpr ha)
    (List.pairwise_map.mpr hb) (hperm.map f)

end InputSelection.ListSum
