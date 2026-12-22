/-!
# Lists

This module defines functions, predicates and lemmas about lists of natural numbers
that the model of change outputs uses, a lemma about `List.find?` that the model of
the limits uses, and lemmas about the sum of a function over a list that the model of
notes uses. It also holds lemmas about the first elements of a list, of a concatenation, of a
merge and of a filtered list, which the model of the note lists of an attempt uses, and the
elements of a list without duplicates that are elements of a sublist, which the model of the
sets of value pools uses. Last, it holds lemmas about a function with errors mapped over a list
(`List.mapM` for `Except`), which the model of the search within a family uses. Core Lean has no
equivalent of these items.
-/

namespace InputSelection.ListNat

/-! ## Sums -/

/-- Each element of a list of natural numbers is at most the sum of the list. -/
theorem le_sum_of_mem {l : List Nat} {v : Nat} (hmem : v ∈ l) : v ≤ l.sum := by
  induction l with
  | nil => cases hmem
  | cons a rest ih =>
    rw [List.sum_cons]
    cases hmem with
    | head => omega
    | tail _ h =>
      have := ih h
      omega

/-- The sum of a list of natural numbers with `q` added to each element is the sum of the
list plus `l.length * q`. -/
theorem sum_map_add (l : List Nat) (q : Nat) :
    (l.map (· + q)).sum = l.sum + l.length * q := by
  induction l with
  | nil => simp
  | cons a rest ih =>
    rw [List.map_cons, List.sum_cons, List.sum_cons, ih, List.length_cons, Nat.succ_mul]
    omega

/-! ## Adding an amount to the first element -/

/-- Adds an amount to the first element of a list. The argument `a` is the amount, and
`l` is the list. The result is `l` with `a` added to its first element. The result is
the empty list when `l` is empty. -/
def addToFirst (a : Nat) (l : List Nat) : List Nat :=
  match l with
  | [] => []
  | v :: rest => (v + a) :: rest

/-- `addToFirst a l` has the length of `l`. -/
@[simp]
theorem length_addToFirst (a : Nat) (l : List Nat) : (addToFirst a l).length = l.length := by
  cases l <;> rfl

/-- If `l` is not empty, then the sum of `addToFirst a l` is the sum of `l` plus `a`. -/
theorem sum_addToFirst (a : Nat) {l : List Nat} (hne : l ≠ []) :
    (addToFirst a l).sum = l.sum + a := by
  cases l with
  | nil => exact absurd rfl hne
  | cons v rest =>
    simp only [addToFirst, List.sum_cons]
    omega

/-! ## Comparison at each position -/

/-- `PointwiseLe ms vs` holds when the lists `ms` and `vs` have the same length and each
element of `ms` is at most the element at the same position in `vs`. -/
def PointwiseLe : List Nat → List Nat → Prop
  | [], [] => True
  | m :: ms, v :: vs => m ≤ v ∧ PointwiseLe ms vs
  | [], _ :: _ => False
  | _ :: _, [] => False

/-- `PointwiseLe ms vs` is decidable. The instance is defined by cases on the two lists,
so `decide` can evaluate it. -/
instance instDecidablePointwiseLe : (ms vs : List Nat) → Decidable (PointwiseLe ms vs)
  | [], [] => instDecidableTrue
  | m :: ms, v :: vs =>
    @instDecidableAnd (m ≤ v) (PointwiseLe ms vs) (Nat.decLe m v)
      (instDecidablePointwiseLe ms vs)
  | [], _ :: _ => instDecidableFalse
  | _ :: _, [] => instDecidableFalse

namespace PointwiseLe

/-- If `PointwiseLe ms vs` holds, then `ms` and `vs` have the same length. -/
theorem length_eq {ms vs : List Nat} (h : PointwiseLe ms vs) : ms.length = vs.length := by
  induction ms generalizing vs with
  | nil =>
    cases vs with
    | nil => rfl
    | cons _ _ => exact h.elim
  | cons m ms ih =>
    cases vs with
    | nil => exact h.elim
    | cons v vs =>
      simp only [List.length_cons]
      rw [ih h.2]

/-- `PointwiseLe ms ms` holds for every list `ms`. -/
theorem refl (ms : List Nat) : PointwiseLe ms ms := by
  induction ms with
  | nil => trivial
  | cons m rest ih => exact ⟨Nat.le_refl m, ih⟩

/-- If `PointwiseLe ms vs` holds, then `PointwiseLe ms (addToFirst a vs)` holds. -/
theorem addToFirst_right {ms vs : List Nat} (a : Nat) (h : PointwiseLe ms vs) :
    PointwiseLe ms (addToFirst a vs) := by
  cases ms with
  | nil =>
    cases vs with
    | nil => trivial
    | cons _ _ => exact h.elim
  | cons m ms =>
    cases vs with
    | nil => exact h.elim
    | cons v vs => exact ⟨Nat.le_trans h.1 (Nat.le_add_right v a), h.2⟩

/-- `PointwiseLe ms (ms.map (· + q))` holds for every list `ms` and every `q`. -/
theorem map_add (ms : List Nat) (q : Nat) : PointwiseLe ms (ms.map (· + q)) := by
  induction ms with
  | nil => trivial
  | cons m rest ih => exact ⟨Nat.le_add_right m q, ih⟩

/-- Let `PointwiseLe ms vs` hold. If every element of `ms` is at least `T`, then every
element of `vs` is at least `T`. -/
theorem le_of_mem {ms vs : List Nat} {T : Nat} (h : PointwiseLe ms vs)
    (hms : ∀ m ∈ ms, T ≤ m) : ∀ v ∈ vs, T ≤ v := by
  induction ms generalizing vs with
  | nil =>
    cases vs with
    | nil => intro v hv; cases hv
    | cons _ _ => exact h.elim
  | cons m ms ih =>
    cases vs with
    | nil => exact h.elim
    | cons v vs =>
      intro w hw
      cases hw with
      | head => exact Nat.le_trans (hms m List.mem_cons_self) h.1
      | tail _ hw' => exact ih h.2 (fun m' hm => hms m' (List.mem_cons_of_mem _ hm)) w hw'

end PointwiseLe

end InputSelection.ListNat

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

/-! ## The first elements of a list -/

namespace InputSelection.ListTake

/-- Let `min i l.length ≤ k`. Then the first `i` elements of the first `k` elements of `l` are
the first `i` elements of `l`. -/
theorem take_take_of_min_length_le {α : Type} {l : List α} {i k : Nat}
    (h : min i l.length ≤ k) : (l.take k).take i = l.take i := by
  rw [List.take_take, List.take_eq_take_iff]
  omega

/-- The first `k` elements of the first `k` elements of `l₁` followed by the first `k` elements
of `l₂` are the first `k` elements of `l₁ ++ l₂`. -/
theorem take_append_take_take {α : Type} (l₁ l₂ : List α) (k : Nat) :
    (l₁.take k ++ l₂.take k).take k = (l₁ ++ l₂).take k := by
  rw [List.take_append, List.take_append, List.length_take, List.take_take, List.take_take,
    Nat.min_self]
  have hk : min (k - min k l₁.length) k = k - l₁.length := by omega
  rw [hk]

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

/-! ## A function with errors mapped over a list -/

namespace InputSelection.ListExcept

variable {α β ε : Type}

/-- When `f a` returns `.ok b`, mapping `f` over `a :: l` returns `b` followed by the result of
mapping `f` over `l`, or the error of that. -/
theorem mapM_cons_of_ok {f : α → Except ε β} {a : α} {b : β} (hb : f a = .ok b) (l : List α) :
    (a :: l).mapM f = (l.mapM f).map (b :: ·) := by
  rw [List.mapM_cons, hb]
  cases l.mapM f with
  | error e => rfl
  | ok bs => rfl

/-- When `f a` returns `.error e`, mapping `f` over `a :: l` returns `.error e`. -/
theorem mapM_cons_of_error {f : α → Except ε β} {a : α} {e : ε} (he : f a = .error e)
    (l : List α) : (a :: l).mapM f = .error e := by
  rw [List.mapM_cons, he]
  rfl

/-- When mapping `f` over `a :: l` returns `.ok rs`, `f a` returns `.ok b`, mapping `f` over `l`
returns `.ok bs`, and `rs` is `b :: bs`. -/
theorem exists_of_mapM_cons_eq_ok {f : α → Except ε β} {a : α} {l : List α} {rs : List β}
    (h : (a :: l).mapM f = .ok rs) :
    ∃ b bs, f a = .ok b ∧ l.mapM f = .ok bs ∧ b :: bs = rs := by
  cases ha : f a with
  | error e =>
    rw [mapM_cons_of_error ha] at h
    nomatch h
  | ok b =>
    rw [mapM_cons_of_ok ha] at h
    cases hl : l.mapM f with
    | error e =>
      rw [hl] at h
      nomatch h
    | ok bs =>
      rw [hl] at h
      exact ⟨b, bs, rfl, rfl, Except.ok.inj h⟩

/-- When mapping `f` over `l` returns `.ok rs`, every element `a` of `l` has a result `.ok r` of
`f a` with `r` an element of `rs`. -/
theorem exists_mem_of_mapM_eq_ok {f : α → Except ε β} :
    ∀ {l : List α} {rs : List β}, l.mapM f = .ok rs → ∀ a ∈ l, ∃ r ∈ rs, f a = .ok r
  | [], _, _, _, ha => absurd ha List.not_mem_nil
  | x :: l, rs, h, a, ha => by
    obtain ⟨b, bs, hx, hl, hrs⟩ := exists_of_mapM_cons_eq_ok h
    rw [← hrs]
    cases List.mem_cons.mp ha with
    | inl hax => exact ⟨b, List.mem_cons_self, by rw [hax, hx]⟩
    | inr hal =>
      obtain ⟨r, hr, hfr⟩ := exists_mem_of_mapM_eq_ok hl a hal
      exact ⟨r, List.mem_cons_of_mem b hr, hfr⟩

/-- When mapping `f` over `l` returns `.ok rs`, every element `r` of `rs` is the result `.ok r` of
`f a` for an element `a` of `l`. -/
theorem exists_mem_of_mem_of_mapM_eq_ok {f : α → Except ε β} :
    ∀ {l : List α} {rs : List β}, l.mapM f = .ok rs → ∀ r ∈ rs, ∃ a ∈ l, f a = .ok r
  | [], rs, h, r, hr => by
    have hrs : [] = rs := Except.ok.inj h
    rw [← hrs] at hr
    exact absurd hr List.not_mem_nil
  | x :: l, rs, h, r, hr => by
    obtain ⟨b, bs, hx, hl, hrs⟩ := exists_of_mapM_cons_eq_ok h
    rw [← hrs] at hr
    cases List.mem_cons.mp hr with
    | inl hrb => exact ⟨x, List.mem_cons_self, by rw [hrb, hx]⟩
    | inr hrbs =>
      obtain ⟨a, ha, hfa⟩ := exists_mem_of_mem_of_mapM_eq_ok hl r hrbs
      exact ⟨a, List.mem_cons_of_mem x ha, hfa⟩

/-- When mapping `f` over `l` returns `.error e`, the list is `pre ++ a :: post`, `f` returns no
error at any element of `pre`, and `f a` returns `.error e`. -/
theorem exists_of_mapM_eq_error {f : α → Except ε β} :
    ∀ {l : List α} {e : ε}, l.mapM f = .error e →
      ∃ pre a post, l = pre ++ a :: post ∧ (∀ b ∈ pre, (f b).isOk = true) ∧ f a = .error e
  | [], _, h => nomatch h
  | x :: l, e, h => by
    cases hx : f x with
    | error e' =>
      rw [mapM_cons_of_error hx] at h
      have he : e' = e := Except.error.inj h
      rw [he] at hx
      exact ⟨[], x, l, rfl, fun _ hb => absurd hb List.not_mem_nil, hx⟩
    | ok b =>
      rw [mapM_cons_of_ok hx] at h
      cases hl : l.mapM f with
      | ok bs =>
        rw [hl] at h
        nomatch h
      | error e' =>
        rw [hl] at h
        have he : e' = e := Except.error.inj h
        rw [he] at hl
        obtain ⟨pre, a, post, hsplit, hpre, ha⟩ := exists_of_mapM_eq_error hl
        refine ⟨x :: pre, a, post, by rw [hsplit]; rfl, fun c hc => ?_, ha⟩
        cases List.mem_cons.mp hc with
        | inl hcx =>
          rw [hcx, hx]
          rfl
        | inr hcpre => exact hpre c hcpre

/-- The converse of `ListExcept.exists_of_mapM_eq_error`. When `f` returns no error at any element
of `pre` and `f a` returns `.error e`, mapping `f` over `pre ++ a :: post` returns `.error e`. -/
theorem mapM_append_cons_of_error {f : α → Except ε β} {a : α} {e : ε} (he : f a = .error e) :
    ∀ {pre : List α}, (∀ b ∈ pre, (f b).isOk = true) → ∀ post : List α,
      (pre ++ a :: post).mapM f = .error e
  | [], _, post => mapM_cons_of_error he post
  | x :: pre, hpre, post => by
    cases hx : f x with
    | error e' =>
      have hok := hpre x List.mem_cons_self
      rw [hx] at hok
      nomatch hok
    | ok b =>
      rw [List.cons_append, mapM_cons_of_ok hx,
        mapM_append_cons_of_error he (fun y hy => hpre y (List.mem_cons_of_mem x hy)) post]
      rfl

end InputSelection.ListExcept
