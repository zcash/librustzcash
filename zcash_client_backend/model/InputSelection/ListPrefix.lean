/-!
# The first elements of a list

This module holds lemmas about the first elements of a list: the elements before the result of
`List.find?` do not satisfy its predicate, which the model of the limits uses; the first elements of
the first elements of a list, of a merge of first elements, and of a filtered list whose elements
before an element that passes the filter also pass it, which the model of the note lists uses; the
elements of a list without duplicates that are elements of a sublist, in the order of the list,
which the model of the sets of value pools uses; and the elements of a list but the last, which the
models of the earlier value pools and of the sets of sources use. Core Lean has no equivalent of
these items. -/

/-! ## The first element that satisfies a predicate -/

namespace InputSelection.ListFind

/-- If `l.find? p` returns `b`, then `p` is `false` for every element of `l` before the
first occurrence of `b`: for every `a` in `l.takeWhile (fun x => !decide (x = b))`,
`p a = false`. -/
theorem eq_false_of_mem_takeWhile {α : Type} [DecidableEq α] {p : α → Bool} {b a : α} :
    ∀ {l : List α}, l.find? p = some b → a ∈ l.takeWhile (fun x => !decide (x = b)) →
      p a = false
  | [], _, ha => by
    simp at ha
  | c :: t, h, ha => by
    have hb : p b = true := List.find?_some h
    by_cases hc : p c = true
    · rw [List.find?_cons_of_pos hc] at h
      have hcb : c = b := Option.some.inj h
      subst hcb
      simp at ha
    · have hcf : p c = false := by simpa using hc
      rw [List.find?_cons_of_neg (by simpa using hc)] at h
      have hcb : c ≠ b := by
        intro hcb
        subst hcb
        rw [hb] at hcf
        exact Bool.noConfusion hcf
      rw [List.takeWhile_cons_of_pos (by simpa using hcb)] at ha
      cases ha with
      | head => exact hcf
      | tail _ hmem => exact eq_false_of_mem_takeWhile h hmem

end InputSelection.ListFind

/-! ## The first elements of a list -/

namespace InputSelection.ListTake

/-- Let `min i l.length ≤ k`. Then the first `i` elements of the first `k` elements of `l` are
the first `i` elements of `l`. -/
theorem take_take_of_min_length_le {α : Type} {l : List α} {i k : Nat}
    (h : min i l.length ≤ k) : (l.take k).take i = l.take i := by
  rw [List.take_take, List.take_eq_take_iff]
  omega

end InputSelection.ListTake

/-! ## Merging two lists -/

namespace InputSelection.ListMerge

/-- The first `k` elements of a merge depend only on the first `k` elements of each list. For
every comparison `le`, and for `k ≤ i` and `k ≤ j`, the first `k` elements of the merge of the
first `i` elements of `l₁` and the first `j` elements of `l₂` are the first `k` elements of the
merge of `l₁` and `l₂`. -/
theorem take_merge_take_take {α : Type} (le : α → α → Bool) :
    ∀ (k i j : Nat) (l₁ l₂ : List α), k ≤ i → k ≤ j →
      ((l₁.take i).merge (l₂.take j) le).take k = (l₁.merge l₂ le).take k := by
  intro k
  induction k with
  | zero =>
    intro i j l₁ l₂ _ _
    rw [List.take_zero, List.take_zero]
  | succ k ih =>
    intro i j l₁ l₂ hi hj
    obtain ⟨i, rfl⟩ : ∃ i', i = i' + 1 := ⟨i - 1, by omega⟩
    obtain ⟨j, rfl⟩ : ∃ j', j = j' + 1 := ⟨j - 1, by omega⟩
    cases l₁ with
    | nil =>
      rw [List.take_nil, List.nil_merge, List.nil_merge, List.take_take, Nat.min_eq_left hj]
    | cons a t₁ =>
      cases l₂ with
      | nil =>
        rw [List.take_nil, List.merge_right, List.merge_right, List.take_take,
          Nat.min_eq_left hi]
      | cons b t₂ =>
        rw [List.take_succ_cons, List.take_succ_cons]
        by_cases hab : le a b = true
        · have h := ih i (j + 1) t₁ (b :: t₂) (by omega) (by omega)
          rw [List.take_succ_cons] at h
          rw [List.cons_merge_cons_pos _ _ _ hab, List.cons_merge_cons_pos _ _ _ hab,
            List.take_succ_cons, List.take_succ_cons, h]
        · have h := ih (i + 1) j (a :: t₁) t₂ (by omega) (by omega)
          rw [List.take_succ_cons] at h
          rw [List.cons_merge_cons_neg _ _ _ hab, List.cons_merge_cons_neg _ _ _ hab,
            List.take_succ_cons, List.take_succ_cons, h]

end InputSelection.ListMerge

/-! ## Filtering the first elements of a list -/

namespace InputSelection.ListFilter

/-- Let every element of `l` satisfy `p` whenever some element after it satisfies `p`. Then the
elements of the first `k` elements of `l` that satisfy `p` are the first `k` elements of `l` that
satisfy `p`. -/
theorem filter_take_of_pairwise {α : Type} {p : α → Bool} :
    ∀ {l : List α}, l.Pairwise (fun a b => p b = true → p a = true) → ∀ k : Nat,
      (l.take k).filter p = (l.filter p).take k
  | [], _, k => by rw [List.take_nil, List.filter_nil, List.take_nil]
  | _ :: _, _, 0 => by rw [List.take_zero, List.filter_nil, List.take_zero]
  | a :: t, h, k + 1 => by
    obtain ⟨ha, ht⟩ := List.pairwise_cons.mp h
    rw [List.take_succ_cons]
    by_cases hpa : p a = true
    · rw [List.filter_cons_of_pos hpa, List.filter_cons_of_pos hpa, List.take_succ_cons,
        filter_take_of_pairwise ht k]
    · have hnil : t.filter p = [] :=
        List.filter_eq_nil_iff.mpr fun b hb hpb => hpa (ha b hb hpb)
      have hnil' : (t.take k).filter p = [] :=
        List.filter_eq_nil_iff.mpr fun b hb hpb => hpa (ha b (List.mem_of_mem_take hb) hpb)
      rw [List.filter_cons_of_neg hpa, List.filter_cons_of_neg hpa, hnil, hnil', List.take_nil]

/-- Let `l` be a sublist of a list `xs` without duplicates. Then the elements of `xs` that are
elements of `l`, in the order of `xs`, are the list `l`. -/
theorem filter_mem_eq_of_sublist {α : Type} [DecidableEq α] {l xs : List α}
    (hsub : l.Sublist xs) (hnodup : xs.Nodup) : xs.filter (fun y => decide (y ∈ l)) = l := by
  induction hsub with
  | slnil => rfl
  | @cons l₁ l₂ a hsub ih =>
    obtain ⟨ha, ht⟩ := List.nodup_cons.mp hnodup
    have hna : decide (a ∈ l₁) = false := decide_eq_false fun h => ha (hsub.subset h)
    rw [List.filter_cons_of_neg (by rw [hna]; exact Bool.false_ne_true)]
    exact ih ht
  | @cons_cons l₁ l₂ a hsub ih =>
    obtain ⟨ha, ht⟩ := List.nodup_cons.mp hnodup
    have hpa : decide (a ∈ a :: l₁) = true := decide_eq_true List.mem_cons_self
    rw [List.filter_cons_of_pos (p := fun y => decide (y ∈ a :: l₁)) hpa]
    have hcongr :
        l₂.filter (fun y => decide (y ∈ a :: l₁)) = l₂.filter (fun y => decide (y ∈ l₁)) :=
      List.filter_congr fun y hy => by
        have hne : y ≠ a := fun h => ha (h ▸ hy)
        rw [decide_eq_decide, List.mem_cons, or_iff_right hne]
    rw [hcongr, ih ht]

end InputSelection.ListFilter

/-! ## The elements but the last -/

namespace InputSelection.ListLast

/-- A list as its elements but the last, followed by the last. If `l.getLast? = some a`, then
`l.dropLast ++ [a] = l`. -/
theorem dropLast_append_of_getLast? {α : Type} {l : List α} {a : α} (h : l.getLast? = some a) :
    l.dropLast ++ [a] = l := by
  obtain ⟨ys, rfl⟩ := List.getLast?_eq_some_iff.mp h
  rw [List.dropLast_concat]

/-- For a list `l` without duplicates with the last element `a`, the elements but the last have no
duplicate, and `a` is not one of them. -/
theorem nodup_dropLast_and_not_mem {α : Type} {l : List α} {a : α} (hnd : l.Nodup)
    (h : l.getLast? = some a) : l.dropLast.Nodup ∧ a ∉ l.dropLast := by
  rw [← dropLast_append_of_getLast? h] at hnd
  obtain ⟨hdrop, _, hdisj⟩ := List.nodup_append.mp hnd
  exact ⟨hdrop, fun hmem => hdisj a hmem a (List.mem_singleton_self a) rfl⟩

end InputSelection.ListLast
