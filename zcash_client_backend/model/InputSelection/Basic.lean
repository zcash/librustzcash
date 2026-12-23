import InputSelection.ListPrefix

/-!
# Value pools, sums, spend counts, input totals and amounts

This module defines the shielded value pools with their pool order, sets of value pools with
their value pools in the pool order, each once, and their first value pools in that order, sums
over the value pools, spend counts, input totals, and amounts in zatoshis with the range of
`Zatoshis`.
No other model module names a particular value pool in code.

## Natural numbers and amounts

Each rule of the model is a predicate over natural numbers (`Nat`). A sum of natural
numbers has no overflow.

An amount that a wallet stores has the type `Zatoshis`, with the range from 0 to
`MAX_MONEY`. For a sum outside that range, the functions `Zatoshis.ofNat?`,
`Zatoshis.add?` and `Zatoshis.sum?` return `none`.
-/

namespace InputSelection

/-! ## Value pools -/

/-- A value pool: one of the shielded value pools Sapling, Orchard and Ironwood. The
constructors are listed in the pool order: the order in which the network upgrades
introduced the value pools. -/
inductive Pool where
  /-- The Sapling value pool. -/
  | sapling
  /-- The Orchard value pool. -/
  | orchard
  /-- The Ironwood value pool. -/
  | ironwood
  deriving DecidableEq, Repr

namespace Pool

/-- The list of all value pools, in the pool order: Sapling, Orchard, Ironwood. -/
def all : List Pool := [sapling, orchard, ironwood]

/-- Every value pool occurs in `Pool.all`. -/
theorem mem_all (p : Pool) : p ∈ all := by
  cases p <;> simp [all]

/-- `Pool.all` lists each value pool once. -/
theorem all_nodup : all.Nodup := by
  simp [all]

/-- A predicate holds for every value pool exactly when the predicate holds for Sapling,
for Orchard and for Ironwood. -/
theorem forall_iff (P : Pool → Prop) :
    (∀ p, P p) ↔ (P sapling ∧ P orchard ∧ P ironwood) := by
  constructor
  · intro h
    exact ⟨h sapling, h orchard, h ironwood⟩
  · intro ⟨hs, ho, hi⟩ p
    cases p
    · exact hs
    · exact ho
    · exact hi

/-- A predicate holds for some value pool exactly when the predicate holds for Sapling,
for Orchard or for Ironwood. -/
theorem exists_iff (P : Pool → Prop) :
    (∃ p, P p) ↔ (P sapling ∨ P orchard ∨ P ironwood) := by
  constructor
  · intro ⟨p, hp⟩
    cases p
    · exact Or.inl hp
    · exact Or.inr (Or.inl hp)
    · exact Or.inr (Or.inr hp)
  · intro h
    match h with
    | .inl hs => exact ⟨sapling, hs⟩
    | .inr (.inl ho) => exact ⟨orchard, ho⟩
    | .inr (.inr hi) => exact ⟨ironwood, hi⟩

/-- For a decidable predicate `P` on value pools, the statement "`P` holds for every value
pool" is decidable. The instance is the conjunction of `P` at each of the three value
pools. -/
instance decForall (P : Pool → Prop) [DecidablePred P] : Decidable (∀ p, P p) :=
  decidable_of_iff _ (forall_iff P).symm

/-- For a decidable predicate `P` on value pools, the statement "`P` holds for some value
pool" is decidable. The instance is the disjunction of `P` at each of the three value
pools. -/
instance decExists (P : Pool → Prop) [DecidablePred P] : Decidable (∃ p, P p) :=
  decidable_of_iff _ (exists_iff P).symm

/-- Equality of functions on the value pools is decidable when equality of their values is
decidable. Two functions are equal exactly when they have the same value at each value pool. The
instance is the conjunction of the equalities at the three value pools, so `decide` can evaluate it.
For a set of value pools (`PoolSet`), two sets are equal exactly when each value pool is in both
sets or in neither. -/
instance decEqFun {α : Type} [DecidableEq α] : DecidableEq (Pool → α) := fun f g =>
  decidable_of_iff (∀ p, f p = g p) ⟨funext, fun h _ => h ▸ rfl⟩

/-- The position of a value pool in the pool order. The argument is the value pool. The
result is 0 for Sapling, 1 for Orchard and 2 for Ironwood. -/
def index : Pool → Nat
  | sapling => 0
  | orchard => 1
  | ironwood => 2

/-- The position of `x` in the list `Pool.all` is `x.index`. -/
theorem idxOf_all (x : Pool) : all.idxOf x = x.index := by
  cases x <;> rfl

/-- The first value pool in the pool order that satisfies a predicate. The argument `p`
is the predicate. The result is `some x` for the first value pool `x` of `Pool.all` with
`p x = true`, and `none` when no value pool satisfies `p`. -/
def first? (p : Pool → Bool) : Option Pool :=
  all.find? p

/-- `Pool.first? p` is `none` exactly when no value pool satisfies `p`. -/
theorem first?_eq_none_iff (p : Pool → Bool) : first? p = none ↔ ∀ y, p y = false := by
  rw [forall_iff]
  cases hs : p sapling <;> cases ho : p orchard <;> cases hi : p ironwood <;>
    simp [first?, all, hs, ho, hi]

/-- `Pool.first? p` is `some x` exactly when `x` satisfies `p` and no value pool before `x`
in the pool order satisfies `p`. -/
theorem first?_eq_some_iff (p : Pool → Bool) (x : Pool) :
    first? p = some x ↔ (p x = true ∧ ∀ y, y.index < x.index → p y = false) := by
  rw [forall_iff]
  cases hs : p sapling <;> cases ho : p orchard <;> cases hi : p ironwood <;>
    cases x <;> simp [first?, all, index, hs, ho, hi]

/-- A function on the value pools with one value replaced. The argument `f` is the
function, `x` is a value pool, and `v` is the new value. The result is `v` at `x`, and
`f y` at every other value pool `y`. -/
def update {α : Type} (f : Pool → α) (x : Pool) (v : α) : Pool → α :=
  fun y => if y = x then v else f y

/-- `Pool.update f x v` has the value `v` at `x`. -/
@[simp]
theorem update_self {α : Type} (f : Pool → α) (x : Pool) (v : α) : update f x v x = v := by
  simp [update]

/-- `Pool.update f x v` has the value `f y` at every value pool `y` other than `x`. -/
@[simp]
theorem update_of_ne {α : Type} {y x : Pool} (h : y ≠ x) (f : Pool → α) (v : α) :
    update f x v y = f y := by
  simp [update, h]

/-- `Pool.update f x (f x)` is `f`. -/
theorem update_eq_self {α : Type} (f : Pool → α) (x : Pool) : update f x (f x) = f := by
  funext y
  by_cases hy : y = x
  · rw [hy, update_self]
  · rw [update_of_ne hy]

/-- An element of the list at `y` of the lists that are empty except for the list `l` at `x`: if
`e` is in `Pool.update (fun _ => []) x l y`, then `y = x` and `e` is in `l`. -/
theorem mem_update_nil {α : Type} {x y : Pool} {l : List α} {e : α}
    (h : e ∈ update (fun _ => []) x l y) : y = x ∧ e ∈ l := by
  by_cases hy : y = x
  · rw [hy, update_self] at h
    exact ⟨hy, h⟩
  · rw [update_of_ne hy] at h
    exact absurd h List.not_mem_nil

end Pool

/-! ## Sets of value pools -/

/-- A set of value pools. The value pool `x` is in the set `s` when `s x = true`. -/
abbrev PoolSet := Pool → Bool

namespace PoolSet

/-- The set of value pools with the given membership of each value pool. The argument `s`
is the membership of Sapling, `o` is the membership of Orchard, and `i` is the membership
of Ironwood. -/
def ofBools (s o i : Bool) : PoolSet
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-- Every set of value pools `s` is `ofBools (s .sapling) (s .orchard) (s .ironwood)`. -/
theorem eq_ofBools (s : PoolSet) : s = ofBools (s .sapling) (s .orchard) (s .ironwood) := by
  funext p
  cases p <;> rfl

/-- A predicate holds for every set of value pools exactly when the predicate holds for
`ofBools a b c` for all Booleans `a`, `b` and `c`. -/
theorem forall_iff (P : PoolSet → Prop) :
    (∀ s, P s) ↔ ∀ a b c : Bool, P (ofBools a b c) := by
  constructor
  · intro h a b c
    exact h (ofBools a b c)
  · intro h s
    rw [eq_ofBools s]
    exact h (s .sapling) (s .orchard) (s .ironwood)

/-- For a decidable predicate `P` on sets of value pools, the statement "`P` holds for
every set of value pools" is decidable. The instance is the conjunction of `P` at each of
the eight sets of value pools. -/
instance decForall (P : PoolSet → Prop) [DecidablePred P] : Decidable (∀ s, P s) :=
  decidable_of_iff _ (forall_iff P).symm

/-- The list of the eight sets of value pools: `ofBools a b c` for all Booleans `a`, `b` and
`c`. -/
def all : List PoolSet :=
  [false, true].flatMap fun a => [false, true].flatMap fun b => [false, true].map (ofBools a b)

/-- Every set of value pools is an element of `PoolSet.all`. -/
theorem mem_all (s : PoolSet) : s ∈ all := by
  rw [eq_ofBools s]
  cases s .sapling <;> cases s .orchard <;> cases s .ironwood <;> decide

/-! ### Sets of value pools in the pool order -/

/-- The set of the value pools of a list. The argument `l` is the list. The value pool `x` is
in the result when `x` is an element of `l`. -/
def ofList (l : List Pool) : PoolSet := fun x => decide (x ∈ l)

/-- The set whose only value pool is `x`. The argument `x` is the value pool. The result is
`ofList [x]`. -/
def single (x : Pool) : PoolSet := ofList [x]

/-- The value pools of a set in the pool order. The argument `s` is the set. The result is the
list of the value pools `x` of `Pool.all` with `s x = true`, in the order of `Pool.all`. -/
def members (s : PoolSet) : List Pool := Pool.all.filter s

/-- The number of value pools of a set. The argument `s` is the set. The result is the length
of `s.members`. -/
def card (s : PoolSet) : Nat := s.members.length

/-- The first value pools of a set in the pool order. The argument `s` is the set, and `k` is a
number. The result is the set of the first `k` value pools of `s.members`: the set
`ofList (s.members.take k)`. When `s` has at most `k` value pools, the result has the value
pools of `s`. -/
def firstPools (s : PoolSet) (k : Nat) : PoolSet := ofList (s.members.take k)

/-- The value pool `x` is in `ofList l` exactly when `x` is an element of `l`. -/
theorem ofList_eq_true_iff (l : List Pool) (x : Pool) : ofList l x = true ↔ x ∈ l :=
  decide_eq_true_iff

/-- The value pool `y` is in `single x` exactly when `y = x`. -/
theorem single_eq_true_iff (x y : Pool) : single x y = true ↔ y = x := by
  rw [single, ofList_eq_true_iff, List.mem_singleton]

/-- The value pool `x` is in `single x`. -/
theorem single_self (x : Pool) : single x x = true :=
  (single_eq_true_iff x x).mpr rfl

/-- The value pool `y` is not in `single x` exactly when `y ≠ x`. -/
theorem single_eq_false_iff (x y : Pool) : single x y = false ↔ y ≠ x := by
  rw [← Bool.not_eq_true, single_eq_true_iff]

/-- The value pool `x` is an element of `s.members` exactly when `x` is in `s`. -/
theorem mem_members_iff (s : PoolSet) (x : Pool) : x ∈ s.members ↔ s x = true := by
  rw [members, List.mem_filter]
  exact ⟨fun h => h.2, fun h => ⟨Pool.mem_all x, h⟩⟩

/-- For a sublist `l` of `Pool.all`, the value pools of `ofList l` in the pool order are `l`. -/
theorem members_ofList_of_sublist {l : List Pool} (h : l.Sublist Pool.all) :
    (ofList l).members = l :=
  ListFilter.filter_mem_eq_of_sublist h Pool.all_nodup

/-- The value pools of `s.firstPools k` in the pool order are the first `k` value pools of
`s.members`. -/
theorem members_firstPools (s : PoolSet) (k : Nat) :
    (s.firstPools k).members = s.members.take k :=
  members_ofList_of_sublist ((List.take_sublist k _).trans List.filter_sublist)

/-- The set `s.firstPools k` has the lesser of `k` and the number of value pools of `s` as its
number of value pools. -/
theorem card_firstPools (s : PoolSet) (k : Nat) : (s.firstPools k).card = min k s.card := by
  rw [card, members_firstPools, List.length_take]
  rfl

/-- Every value pool of `s.firstPools k` is in `s`. -/
theorem eq_true_of_firstPools {s : PoolSet} {k : Nat} {x : Pool} (h : s.firstPools k x = true) :
    s x = true := by
  rw [firstPools, ofList_eq_true_iff] at h
  exact (mem_members_iff s x).mp (List.mem_of_mem_take h)

/-- The value pools of `single x` in the pool order are `[x]`. -/
theorem members_single (x : Pool) : (single x).members = [x] :=
  members_ofList_of_sublist (List.singleton_sublist.mpr (Pool.mem_all x))

/-- The set `single x` has one value pool. -/
theorem card_single (x : Pool) : (single x).card = 1 := by
  rw [card, members_single]
  rfl


/-- The list `s.members` lists each value pool once. -/
theorem nodup_members (s : PoolSet) : s.members.Nodup :=
  Pool.all_nodup.filter s

/-- A set whose value pools in the pool order are `[x]` is `single x`. -/
theorem eq_single_of_members_eq {s : PoolSet} {x : Pool} (h : s.members = [x]) :
    s = single x := by
  funext y
  rw [Bool.eq_iff_iff, ← mem_members_iff, h, single_eq_true_iff, List.mem_singleton]

/-- A set with a positive number of value pools has a value pool. -/
theorem exists_of_card_pos {s : PoolSet} (h : 0 < s.card) : ∃ x, s x = true := by
  cases hm : s.members with
  | nil =>
    rw [card, hm] at h
    exact absurd h (Nat.lt_irrefl 0)
  | cons x _ =>
    exact ⟨x, (mem_members_iff s x).mp (by rw [hm]; exact List.mem_cons_self)⟩

end PoolSet

/-! ## Sums over the value pools -/

/-- The sum over all value pools. The argument `f` gives a natural number for each value
pool. The result is the sum of `f p` over every value pool `p`. -/
def sumPools (f : Pool → Nat) : Nat :=
  (Pool.all.map f).sum

/-- The sum over all value pools except one. The argument `f` gives a natural number for
each value pool, and `x` is the value pool to leave out. The result is the sum of `f p`
over every value pool `p` other than `x`. -/
def sumExcept (f : Pool → Nat) (x : Pool) : Nat :=
  sumPools (fun p => if p = x then 0 else f p)

/-- The sum of `f` over all value pools equals `f x` plus the sum of `f` over the value
pools other than `x`. -/
theorem sumPools_eq_add_sumExcept (f : Pool → Nat) (x : Pool) :
    sumPools f = f x + sumExcept f x := by
  cases x <;>
    simp only [sumPools, sumExcept, Pool.all, List.map_cons, List.map_nil, List.sum_cons,
      List.sum_nil, reduceCtorEq, ↓reduceIte] <;>
    omega

/-- The sum of `f x + g x` over all value pools is the sum of `f` plus the sum of `g`. -/
theorem sumPools_add (f g : Pool → Nat) :
    sumPools (fun x => f x + g x) = sumPools f + sumPools g := by
  simp only [sumPools, Pool.all, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

/-- The value of `f` at one value pool is at most the sum of `f` over all value pools. -/
theorem le_sumPools (f : Pool → Nat) (x : Pool) : f x ≤ sumPools f := by
  rw [sumPools_eq_add_sumExcept f x]
  omega

/-- If `f x ≤ g x` for every value pool `x`, then the sum of `f` over all value pools is at
most the sum of `g` over all value pools. -/
theorem sumPools_le_sumPools {f g : Pool → Nat} (h : ∀ x, f x ≤ g x) :
    sumPools f ≤ sumPools g := by
  have hs := h Pool.sapling
  have ho := h Pool.orchard
  have hi := h Pool.ironwood
  simp only [sumPools, Pool.all, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

/-- If `f y = g y` for every value pool `y` other than `x`, then the sum of `f` over the
value pools other than `x` equals the sum of `g` over those value pools. -/
theorem sumExcept_congr {f g : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y = g y) :
    sumExcept f x = sumExcept g x := by
  unfold sumExcept
  have hfun : (fun p => if p = x then 0 else f p) = (fun p => if p = x then 0 else g p) := by
    funext p
    by_cases hp : p = x
    · rw [ite_eq_left hp, ite_eq_left hp]
    · rw [ite_eq_right hp, ite_eq_right hp, h p hp]
  rw [hfun]

/-- If `f y = 0` for every value pool `y` other than `x`, then the sum of `f` over the value
pools other than `x` is 0. -/
theorem sumExcept_eq_zero {f : Pool → Nat} {x : Pool} (h : ∀ y, y ≠ x → f y = 0) :
    sumExcept f x = 0 := by
  rw [sumExcept_congr (g := fun _ => 0) h]
  cases x <;> rfl

/-- If `g` equals `f` at every value pool other than `x`, and `g x = f x + v`, then the sum
of `g` over all value pools is the sum of `f` over all value pools plus `v`. -/
theorem sumPools_eq_add_of_eq_add {f g : Pool → Nat} {x : Pool} {v : Nat}
    (hx : g x = f x + v) (hother : ∀ y, y ≠ x → g y = f y) :
    sumPools g = sumPools f + v := by
  rw [sumPools_eq_add_sumExcept g x, sumPools_eq_add_sumExcept f x, sumExcept_congr hother, hx]
  omega

/-! ## Spend counts and input totals -/

/-- The spend counts of a set of notes: for each value pool, the number of notes of the
set in that value pool. -/
abbrev SpendCounts := Pool → Nat

namespace SpendCounts

/-- The spend counts with one more spend in one value pool. The argument `counts` is the
spend counts, and `x` is the value pool. The result is `counts x + 1` at `x`, and
`counts y` at every other value pool `y`. -/
def addOne (counts : SpendCounts) (x : Pool) : SpendCounts :=
  fun y => if y = x then counts y + 1 else counts y

/-- `counts.addOne x` has `counts x + 1` spends in the value pool `x`. -/
@[simp]
theorem addOne_self (counts : SpendCounts) (x : Pool) : counts.addOne x x = counts x + 1 := by
  simp [addOne]

/-- `counts.addOne x` has `counts y` spends in every value pool `y` other than `x`. -/
theorem addOne_of_ne {y x : Pool} (h : y ≠ x) (counts : SpendCounts) :
    counts.addOne x y = counts y := by
  simp [addOne, h]

/-- Each spend count of `counts` is at most the spend count of `counts.addOne x` in the
same value pool. -/
theorem le_addOne (counts : SpendCounts) (x y : Pool) : counts y ≤ counts.addOne x y := by
  unfold addOne
  split <;> omega

/-- `counts.addOne x` is `counts` with the value `counts x + 1` at `x`:
`Pool.update counts x (counts x + 1)`. -/
theorem addOne_eq_update (counts : SpendCounts) (x : Pool) :
    counts.addOne x = Pool.update counts x (counts x + 1) := by
  funext y
  by_cases hy : y = x
  · rw [hy, addOne_self, Pool.update_self]
  · rw [addOne_of_ne hy, Pool.update_of_ne hy]

/-- More spends in one value pool. Let `i ≤ j`. Then each spend count of `n` with `n x + i` spends
in `x` is at most the spend count of `n` with `n x + j` spends in `x`, in the same value pool. -/
theorem update_add_le_update_add (n : SpendCounts) (x : Pool) {i j : Nat} (h : i ≤ j) (y : Pool) :
    Pool.update n x (n x + i) y ≤ Pool.update n x (n x + j) y := by
  by_cases hy : y = x
  · rw [hy, Pool.update_self, Pool.update_self]
    omega
  · rw [Pool.update_of_ne hy, Pool.update_of_ne hy]
    exact Nat.le_refl _

/-- The spend counts `n` with the value at `y` replaced by 0 and then by `n y` are `n`. -/
theorem update_update_zero_self (n : SpendCounts) (y : Pool) :
    Pool.update (Pool.update n y 0) y (n y) = n := by
  funext z
  by_cases hz : z = y
  · rw [hz, Pool.update_self]
  · rw [Pool.update_of_ne hz, Pool.update_of_ne hz]

end SpendCounts

/-- The input totals of a set of notes: for each value pool, the total value in zatoshis
of the notes of the set in that value pool. -/
abbrev InputTotals := Pool → Nat

/-! ## Amounts -/

/-- `MAX_MONEY`: 21 million ZEC in zatoshis, which is 2,100,000,000,000,000. No amount of
type `Zatoshis` exceeds `MAX_MONEY`. -/
def MAX_MONEY : Nat := 2_100_000_000_000_000

/-- An amount in zatoshis from 0 to `MAX_MONEY` inclusive. This range is the range of
the type `Zatoshis` of the crate `zcash_protocol`. -/
@[ext]
structure Zatoshis where
  /-- The amount in zatoshis. -/
  val : Nat
  /-- Proof that the amount is at most `MAX_MONEY`. -/
  le_max : val ≤ MAX_MONEY
  deriving DecidableEq, Repr

/-- If the sum of `f` over all value pools is at most `MAX_MONEY`, then the value of `f`
at each value pool `x` is at most `MAX_MONEY`. For `f` equal to the input totals, the
conclusion is a bound on each input total. -/
theorem le_maxMoney_of_sumPools_le {f : Pool → Nat} (hmax : sumPools f ≤ MAX_MONEY)
    (x : Pool) : f x ≤ MAX_MONEY :=
  Nat.le_trans (le_sumPools f x) hmax

namespace Zatoshis

/-- Checked construction of an amount. The argument `n` is a number of zatoshis. The
result is the amount `n` when `n` is at most `MAX_MONEY`, and `none` otherwise. -/
def ofNat? (n : Nat) : Option Zatoshis :=
  if h : n ≤ MAX_MONEY then some ⟨n, h⟩ else none

/-- Checked sum of two amounts. The arguments `a` and `b` are the two amounts. The result
is their sum when the sum is at most `MAX_MONEY`, and `none` otherwise. -/
def add? (a b : Zatoshis) : Option Zatoshis :=
  ofNat? (a.val + b.val)

/-- Checked sum of a list of amounts. The argument `xs` is the list. The result is the sum
of the amounts in `xs` when the sum is at most `MAX_MONEY`, and `none` otherwise. -/
def sum? (xs : List Zatoshis) : Option Zatoshis :=
  ofNat? (xs.map val).sum

/-- If `n` is at most `MAX_MONEY`, then `ofNat? n` returns the amount `n`. -/
theorem ofNat?_of_le {n : Nat} (h : n ≤ MAX_MONEY) : ofNat? n = some ⟨n, h⟩ := by
  simp [ofNat?, h]

/-- `ofNat? n` returns an amount exactly when `n` is at most `MAX_MONEY`. -/
theorem ofNat?_isSome_iff (n : Nat) : (ofNat? n).isSome ↔ n ≤ MAX_MONEY := by
  simp [ofNat?]

/-- `ofNat? n` returns `none` exactly when `n` exceeds `MAX_MONEY`. -/
theorem ofNat?_eq_none_iff (n : Nat) : ofNat? n = none ↔ MAX_MONEY < n := by
  simp [ofNat?]

/-- An amount that `ofNat? n` returns has the value `n`. -/
theorem val_of_ofNat?_eq_some {n : Nat} {z : Zatoshis} (h : ofNat? n = some z) :
    z.val = n := by
  unfold ofNat? at h
  split at h
  · cases h
    rfl
  · cases h

/-- `ofNat? n` returns the amount `z` exactly when the value of `z` is `n`. -/
theorem ofNat?_eq_some_iff {n : Nat} {z : Zatoshis} : ofNat? n = some z ↔ z.val = n := by
  constructor
  · exact val_of_ofNat?_eq_some
  · intro h
    subst h
    rw [ofNat?_of_le z.le_max]

/-- `ofNat? n` returns an amount with the value `n` exactly when `n` is at most
`MAX_MONEY`. -/
theorem exists_ofNat?_eq_some_iff (n : Nat) :
    (∃ z, ofNat? n = some z ∧ z.val = n) ↔ n ≤ MAX_MONEY := by
  constructor
  · intro ⟨z, _, hz⟩
    rw [← hz]
    exact z.le_max
  · intro h
    exact ⟨⟨n, h⟩, ofNat?_of_le h, rfl⟩

/-- `add? a b` returns an amount exactly when the sum of the values of `a` and `b` is at
most `MAX_MONEY`. -/
theorem add?_isSome_iff (a b : Zatoshis) :
    (add? a b).isSome ↔ a.val + b.val ≤ MAX_MONEY :=
  ofNat?_isSome_iff _

/-- If the sum of the values of `a` and `b` is at most `MAX_MONEY`, then `add? a b`
returns the amount with that sum as its value. -/
theorem add?_of_le {a b : Zatoshis} (h : a.val + b.val ≤ MAX_MONEY) :
    add? a b = some ⟨a.val + b.val, h⟩ :=
  ofNat?_of_le h

/-- An amount that `add? a b` returns has the value `a.val + b.val`. -/
theorem val_of_add?_eq_some {a b z : Zatoshis} (h : add? a b = some z) :
    z.val = a.val + b.val :=
  val_of_ofNat?_eq_some h

/-- `sum? xs` returns an amount exactly when the sum of the values in `xs` is at most
`MAX_MONEY`. -/
theorem sum?_isSome_iff (xs : List Zatoshis) :
    (sum? xs).isSome ↔ (xs.map val).sum ≤ MAX_MONEY :=
  ofNat?_isSome_iff _

/-- If the sum of the values in `xs` is at most `MAX_MONEY`, then `sum? xs` returns the
amount with that sum as its value. -/
theorem sum?_of_le {xs : List Zatoshis} (h : (xs.map val).sum ≤ MAX_MONEY) :
    sum? xs = some ⟨(xs.map val).sum, h⟩ :=
  ofNat?_of_le h

/-- An amount that `sum? xs` returns has the sum of the values in `xs` as its value. -/
theorem val_of_sum?_eq_some {xs : List Zatoshis} {z : Zatoshis} (h : sum? xs = some z) :
    z.val = (xs.map val).sum :=
  val_of_ofNat?_eq_some h

end Zatoshis

end InputSelection
