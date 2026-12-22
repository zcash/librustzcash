/-!
# Lists

This module defines functions, predicates and lemmas about lists of natural numbers
that the model of change outputs uses, and a lemma about `List.find?` that the model of
the limits uses. Core Lean has no equivalent of these items.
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
