import InputSelection.ListPrefix

/-!
# Value pools, sets of value pools and input classes

This module defines the shielded value pools with their pool order, a function on the value pools
with one value replaced, sets of value pools with their value pools in the pool order, each once,
and their first value pools in that order, and the input classes with their list and the functions
on the input classes from functions on the value pools.

An input class is a set of inputs of a transaction. The layout of a transaction depends on its
inputs only through the number of inputs in each input class. In the model, each input class is the
notes of one value pool.

No other model module names a particular value pool or a particular input class in code, or does
case analysis on an input class.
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

/-! ## Input classes -/

/-- An input class: a set of inputs of a transaction. The layout of a transaction depends on its
inputs only through the number of inputs in each input class. In the model, each input class is
the notes of one value pool. -/
inductive InputClass where
  /-- The notes of the value pool `pool`. -/
  | notes (pool : Pool)
  deriving DecidableEq, Repr

namespace InputClass

/-- The value pool of an input class. The argument `k` is the input class. The result is `some x`
for the notes of the value pool `x`. -/
def pool? : InputClass → Option Pool
  | notes x => some x

/-- The list of all input classes: the notes of each value pool, in the pool order. -/
def all : List InputClass := Pool.all.map notes

/-- Every input class occurs in `InputClass.all`. -/
theorem mem_all (k : InputClass) : k ∈ all := by
  cases k with
  | notes x => exact List.mem_map.mpr ⟨x, Pool.mem_all x, rfl⟩

/-- `InputClass.all` lists each input class once. -/
theorem all_nodup : all.Nodup :=
  List.Pairwise.map notes (fun _ _ hne heq => hne (notes.inj heq)) Pool.all_nodup

/-- An input class whose value pool is `x` is the notes of `x`: if `k.pool? = some x`, then
`k = notes x`. -/
theorem eq_notes_of_pool?_eq_some {k : InputClass} {x : Pool} (h : k.pool? = some x) : k =
    notes x := by
  cases k with
  | notes y =>
    cases h
    rfl

/-- The notes of two different value pools are different input classes: if `y ≠ x`, then
`notes y ≠ notes x`. -/
theorem notes_ne_notes {x y : Pool} (h : y ≠ x) : notes y ≠ notes x :=
  fun heq => h (notes.inj heq)

/-- Every input class of the model is the notes of a value pool. -/
theorem exists_eq_notes (k : InputClass) : ∃ x, k = notes x := by
  cases k with
  | notes x => exact ⟨x, rfl⟩

/-- A predicate holds for every input class exactly when the predicate holds for every input class
of `InputClass.all`. -/
theorem forall_iff_forall_mem (P : InputClass → Prop) : (∀ k, P k) ↔ ∀ k ∈ all, P k :=
  ⟨fun h k _ => h k, fun h k => h k (mem_all k)⟩

/-- For a decidable predicate `P` on the input classes, the statement "`P` holds for every input
class" is decidable. The instance is the conjunction of `P` at the input classes of
`InputClass.all`, so `decide` can evaluate it. -/
instance decForall (P : InputClass → Prop) [DecidablePred P] : Decidable (∀ k, P k) :=
  decidable_of_iff _ (forall_iff_forall_mem P).symm

/-- A predicate holds for some input class exactly when the predicate holds for some input class of
`InputClass.all`. -/
theorem exists_iff_exists_mem (P : InputClass → Prop) : (∃ k, P k) ↔ ∃ k ∈ all, P k :=
  ⟨fun ⟨k, hk⟩ => ⟨k, mem_all k, hk⟩, fun ⟨k, _, hk⟩ => ⟨k, hk⟩⟩

/-- For a decidable predicate `P` on the input classes, the statement "`P` holds for some input
class" is decidable. The instance is the disjunction of `P` at the input classes of
`InputClass.all`, so `decide` can evaluate it. -/
instance decExists (P : InputClass → Prop) [DecidablePred P] : Decidable (∃ k, P k) :=
  decidable_of_iff _ (exists_iff_exists_mem P).symm

/-- Equality of functions on the input classes is decidable when equality of their values is
decidable. Two functions are equal exactly when they have the same value at each input class. The
instance is the conjunction of the equalities at the input classes of `InputClass.all`, so
`decide` can evaluate it. -/
instance decEqFun {α : Type} [DecidableEq α] : DecidableEq (InputClass → α) := fun f g =>
  decidable_of_iff (∀ k, f k = g k) ⟨funext, fun h _ => h ▸ rfl⟩

/-- The function on the input classes from a function on the value pools. The argument `f` is a
function on the value pools, and `other` is a value. The result has the value `f x` at the notes of
each value pool `x`, and the value `other` at every other input class. -/
def ofPools {α : Type} (f : Pool → α) (other : α) (k : InputClass) : α :=
  match k.pool? with
  | some x => f x
  | none => other

/-- `InputClass.ofPools f other` has the value `f x` at the notes of the value pool `x`. -/
@[simp]
theorem ofPools_notes {α : Type} (f : Pool → α) (other : α) (x : Pool) :
    ofPools f other (notes x) = f x :=
  rfl

/-- `InputClass.ofPools f other` has the value `other` at an input class without a value pool. -/
theorem ofPools_of_pool?_eq_none {α : Type} (f : Pool → α) (other : α) {k : InputClass}
    (hk : k.pool? = none) : ofPools f other k = other := by
  unfold ofPools
  rw [hk]

/-- If two functions on the value pools agree at every value pool other than `x`, then the two
functions on the input classes from them agree at every input class other than the notes of `x`:
if `f y = g y` for every `y ≠ x`, and `k ≠ notes x`, then
`ofPools f other k = ofPools g other k`. -/
theorem ofPools_eq_of_ne {α : Type} {f g : Pool → α} {x : Pool} (h : ∀ y, y ≠ x → f y = g y)
    (other : α) {k : InputClass} (hk : k ≠ notes x) : ofPools f other k = ofPools g other k := by
  cases hp : k.pool? with
  | none => rw [ofPools_of_pool?_eq_none f other hp, ofPools_of_pool?_eq_none g other hp]
  | some y =>
    rw [eq_notes_of_pool?_eq_some hp] at hk ⊢
    exact h y fun hyx => hk (congrArg notes hyx)

/-- Let `f x ≤ g (notes x)` at every value pool `x`. Then `InputClass.ofPools f 0` is at most `g`
at every input class. -/
theorem ofPools_le {f : Pool → Nat} {g : InputClass → Nat}
    (h : ∀ x, f x ≤ g (notes x)) : ∀ k, ofPools f 0 k ≤ g k := by
  intro k
  cases hk : k.pool? with
  | none =>
    rw [ofPools_of_pool?_eq_none f 0 hk]
    exact Nat.zero_le _
  | some x =>
    rw [eq_notes_of_pool?_eq_some hk]
    exact h x

/-- Let `f x ≤ g x` at every value pool `x`. Then `InputClass.ofPools f 0` is at most
`InputClass.ofPools g 0` at every input class. -/
theorem ofPools_le_ofPools {f g : Pool → Nat} (h : ∀ x, f x ≤ g x) :
    ∀ k, ofPools f 0 k ≤ ofPools g 0 k :=
  ofPools_le h

/-- The sum of `InputClass.ofPools f 0` over the list of all input classes is the sum of `f` over
the list of all value pools. -/
theorem sum_map_all_ofPools (f : Pool → Nat) :
    (all.map (ofPools f 0)).sum = (Pool.all.map f).sum := by
  rw [all, List.map_map]
  rfl

end InputClass

end InputSelection
