/-!
# The sum of a function over a list

This module holds lemmas about the sum of a function over a list. The lemmas about the sums over the
value pools and over the input classes follow from seven of them: the sum of a sum of two functions;
the sum of a function that is 0 everywhere; the sum of a smaller function; the sum over a list
without duplicates that holds an element `x`, which is the value at `x` plus the sum with the value
0 at `x`; the sum with the value 0 at `x`, for two functions that agree at every other element, and
for a function that is 0 at every other element; and the sum over such a list of a function that
exceeds another function by `v` at `x` and agrees with it at every other element, which is the sum
of the other function plus `v`. The lemmas about notes follow from four further lemmas: the sum of a
function that is positive at every element is 0 exactly when the list is empty; the sum over a list
without duplicates is at most the sum over a list that holds its elements; the first elements of a
list ordered by the function from the greatest value have the greatest sum among as many distinct
elements of the list; and two such lists that are permutations of each other have the same values in
the same order. The last two lemmas about sums compare the first elements up to a bound with fewer
elements of the list, and the sums of two functions over two lists. The module also defines the sum
of optional numbers over a list (`ListSum.sumOption?`). Core Lean has no equivalent of these items.
-/

/-! ## The sum of a function over a list -/

namespace InputSelection.ListSum

/-- The sum of `fun a => f a + g a` over the list `l` is the sum of `f` over `l` plus the sum of
`g` over `l`. -/
theorem sum_map_add {α : Type} (f g : α → Nat) :
    ∀ l : List α, (l.map fun a => f a + g a).sum = (l.map f).sum + (l.map g).sum
  | [] => rfl
  | a :: rest => by
    rw [List.map_cons, List.map_cons, List.map_cons, List.sum_cons, List.sum_cons, List.sum_cons,
      sum_map_add f g rest]
    omega

/-- Let `f a = 0` for every `a`. Then the sum of `f` over the list `l` is 0. -/
theorem sum_map_eq_zero {α : Type} {f : α → Nat} (h : ∀ a, f a = 0) :
    ∀ l : List α, (l.map f).sum = 0
  | [] => rfl
  | a :: rest => by
    rw [List.map_cons, List.sum_cons, h a, sum_map_eq_zero h rest]

/-- Let `f y = g y` for every `y` other than `x`. Then the sum over the list `l` of the function
with the value 0 at `x` and the value of `f` at every other element equals the same sum for `g`. -/
theorem sum_map_ite_congr {α : Type} [DecidableEq α] {f g : α → Nat} {x : α}
    (h : ∀ y, y ≠ x → f y = g y) (l : List α) :
    (l.map fun p => if p = x then 0 else f p).sum =
      (l.map fun p => if p = x then 0 else g p).sum :=
  congrArg List.sum (List.map_congr_left fun p _ => by
    by_cases hp : p = x
    · rw [ite_eq_left hp, ite_eq_left hp]
    · rw [ite_eq_right hp, ite_eq_right hp, h p hp])

/-- Let `f y = 0` for every `y` other than `x`. Then the sum over the list `l` of the function with
the value 0 at `x` and the value of `f` at every other element is 0. -/
theorem sum_map_ite_eq_zero {α : Type} [DecidableEq α] {f : α → Nat} {x : α}
    (h : ∀ y, y ≠ x → f y = 0) (l : List α) :
    (l.map fun p => if p = x then 0 else f p).sum = 0 :=
  sum_map_eq_zero (f := fun p => if p = x then 0 else f p) (fun p => by
    by_cases hp : p = x
    · rw [ite_eq_left hp]
    · rw [ite_eq_right hp]
      exact h p hp) l

/-- Let `f a ≤ g a` for every element `a` of the list `l`. Then the sum of `f` over `l` is at most
the sum of `g` over `l`. -/
theorem sum_map_le_sum_map_of_mem {α : Type} {f g : α → Nat} :
    ∀ {l : List α}, (∀ a ∈ l, f a ≤ g a) → (l.map f).sum ≤ (l.map g).sum
  | [], _ => Nat.le_refl 0
  | a :: rest, h => by
    have ha := h a List.mem_cons_self
    have ih := sum_map_le_sum_map_of_mem fun b hb => h b (List.mem_cons_of_mem a hb)
    rw [List.map_cons, List.map_cons, List.sum_cons, List.sum_cons]
    omega

/-- Let `f a ≤ g a` for every `a`. Then the sum of `f` over the list `l` is at most the sum of `g`
over `l`. -/
theorem sum_map_le_sum_map {α : Type} {f g : α → Nat} (h : ∀ a, f a ≤ g a) (l : List α) :
    (l.map f).sum ≤ (l.map g).sum :=
  sum_map_le_sum_map_of_mem fun a _ => h a

/-- Let the list `l` have no duplicates and hold `x`. Then the sum of `f` over `l` is `f x` plus the
sum over `l` of the function with the value 0 at `x` and the value of `f` at every other
element. -/
theorem sum_map_eq_add_sum_map_ite {α : Type} [DecidableEq α] (f : α → Nat) {x : α} :
    ∀ {l : List α}, l.Nodup → x ∈ l →
      (l.map f).sum = f x + (l.map fun p => if p = x then 0 else f p).sum
  | [], _, hx => absurd hx List.not_mem_nil
  | a :: rest, hnd, hx => by
    obtain ⟨ha, hrest⟩ := List.nodup_cons.mp hnd
    rw [List.map_cons, List.sum_cons, List.map_cons, List.sum_cons]
    by_cases hax : a = x
    · subst hax
      have hsame : (rest.map fun p => if p = a then 0 else f p) = rest.map f :=
        List.map_congr_left fun p hp => ite_eq_right fun hpa : p = a => ha (hpa ▸ hp)
      rw [ite_eq_left rfl, hsame]
      omega
    · have hxr : x ∈ rest := (List.mem_cons.mp hx).resolve_left (Ne.symm hax)
      rw [ite_eq_right hax, sum_map_eq_add_sum_map_ite f hrest hxr]
      omega

/-- Let the list `l` have no duplicates and hold `x`. Let `g x = f x + v`, and let `g y = f y` for
every `y` other than `x`. Then the sum of `g` over `l` is the sum of `f` over `l` plus `v`. -/
theorem sum_map_eq_add_of_eq_add {α : Type} [DecidableEq α] {f g : α → Nat} {x : α} {v : Nat}
    {l : List α} (hl : l.Nodup) (hx : x ∈ l) (hxv : g x = f x + v)
    (hother : ∀ y, y ≠ x → g y = f y) : (l.map g).sum = (l.map f).sum + v := by
  rw [sum_map_eq_add_sum_map_ite g hl hx, sum_map_eq_add_sum_map_ite f hl hx,
    sum_map_ite_congr hother l, hxv]
  omega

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

/-- Let the list `s` have no duplicate, and let the list `l` hold every element of `s` at which `f`
is positive. Let `f a ≤ g a` for every element `a` of `l`. Then the sum of `f` over `s` is at most
the sum of `g` over `l`. -/
theorem sum_map_le_of_nodup_of_pos {α : Type} [DecidableEq α] {f g : α → Nat} {s l : List α}
    (hnd : s.Nodup) (hsub : ∀ a ∈ s, 0 < f a → a ∈ l) (hle : ∀ a ∈ l, f a ≤ g a) :
    (s.map f).sum ≤ (l.map g).sum := by
  have hpos : ∀ s : List α, (s.map f).sum = ((s.filter fun a => decide (0 < f a)).map f).sum := by
    intro s
    induction s with
    | nil => rfl
    | cons a rest ih =>
      rw [List.map_cons, List.sum_cons, ih, List.filter_cons]
      by_cases ha : 0 < f a
      · rw [ite_eq_left (decide_eq_true ha), List.map_cons, List.sum_cons]
      · rw [ite_eq_right fun h => ha (of_decide_eq_true h), Nat.eq_zero_of_not_pos ha, Nat.zero_add]
  rw [hpos s]
  refine Nat.le_trans (sum_map_le_of_nodup_of_subset f (hnd.filter _) fun a ha => ?_)
    (sum_map_le_sum_map_of_mem hle)
  obtain ⟨hmem, hfa⟩ := List.mem_filter.mp ha
  exact hsub a hmem (of_decide_eq_true hfa)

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

/-- Elements of a list against the first elements of the list, up to a bound. Let `all` be ordered
by the value `f` from the greatest, and let `s` be distinct elements of `all`, at most `cap` of
them. Then the first `cap` elements of `all` are at least as many as the elements of `s`, and the
first of them, as many as `s` has, are worth at least the elements of `s`. -/
theorem length_le_and_sum_map_le_take {α : Type} [DecidableEq α] {f : α → Nat} {all s : List α}
    {cap : Nat} (hord : all.Pairwise fun a b => f b ≤ f a) (hs : s.Nodup)
    (hsub : ∀ a ∈ s, a ∈ all) (hcap : s.length ≤ cap) :
    s.length ≤ ((all.take cap).map f).length ∧
      (s.map f).sum ≤ (((all.take cap).map f).take s.length).sum := by
  constructor
  · rw [List.length_map, List.length_take]
    exact Nat.le_min.mpr ⟨hcap, hs.length_le_of_subset hsub⟩
  · rw [← List.map_take, List.take_take, Nat.min_eq_left hcap]
    exact sum_map_le_sum_map_take hord hs hsub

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

/-! ## The sum of optional numbers -/

/-- The sum of the optional numbers of the elements of a list. The argument `f` is an optional
number for each element, and `l` is the list. The result is the sum of `f a` over the elements `a`
of `l` when every `f a` is present, and `none` when one is absent. -/
def sumOption? {α : Type} (f : α → Option Nat) (l : List α) : Option Nat :=
  if ∀ a ∈ l, (f a).isSome = true then some (l.map fun a => (f a).getD 0).sum else none

/-- The sum is `some n` exactly when the number of every element of the list is present and the
numbers sum to `n`. -/
theorem sumOption?_eq_some_iff {α : Type} {f : α → Option Nat} {l : List α} {n : Nat} :
    sumOption? f l = some n ↔
      (∀ a ∈ l, (f a).isSome = true) ∧ (l.map fun a => (f a).getD 0).sum = n := by
  unfold sumOption?
  split
  next h => exact Option.some_inj.trans (and_iff_right h).symm
  next h => exact ⟨fun h' => (nomatch h'), fun h' => absurd h'.1 h⟩

/-- The sum is present exactly when the number of every element of the list is present. -/
theorem sumOption?_isSome_iff {α : Type} {f : α → Option Nat} {l : List α} :
    (sumOption? f l).isSome = true ↔ ∀ a ∈ l, (f a).isSome = true := by
  rw [Option.isSome_iff_exists]
  exact ⟨fun ⟨_, h⟩ => (sumOption?_eq_some_iff.mp h).1,
    fun h => ⟨_, sumOption?_eq_some_iff.mpr ⟨h, rfl⟩⟩⟩

end InputSelection.ListSum
