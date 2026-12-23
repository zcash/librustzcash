import InputSelection.Basic

/-!
# Input classes

This module defines the input classes with their list and the functions on the input classes from
functions on the value pools.

An input class is a set of inputs of a transaction. The layout of a transaction depends on its
inputs only through the number of inputs in each input class. In the model, each input class is the
notes of one value pool.

No other model module names a particular input class in code, or does case analysis on an input
class.
-/

namespace InputSelection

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

/-- A predicate on the input classes holds for every input class when it holds for the notes of
every value pool and for every input class without a value pool. The argument `k` is the input
class. If `P (notes x)` holds for every value pool `x`, and `P j` holds for every input class `j`
with `j.pool? = none`, then `P k` holds. -/
theorem of_notes_of_pool?_eq_none {P : InputClass → Prop} (hnotes : ∀ x, P (notes x))
    (hnone : ∀ j, j.pool? = none → P j) (k : InputClass) : P k := by
  cases hp : k.pool? with
  | none => exact hnone k hp
  | some x =>
    rw [eq_notes_of_pool?_eq_some hp]
    exact hnotes x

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
    (other : α) {k : InputClass} (hk : k ≠ notes x) : ofPools f other k = ofPools g other k :=
  of_notes_of_pool?_eq_none (P := fun j => j ≠ notes x → ofPools f other j = ofPools g other j)
    (fun y hy => h y fun hyx => hy (congrArg notes hyx))
    (fun _ hp _ => by rw [ofPools_of_pool?_eq_none f other hp, ofPools_of_pool?_eq_none g other hp])
    k hk

/-- Let `f x ≤ g (notes x)` at every value pool `x`. Then `InputClass.ofPools f 0` is at most `g`
at every input class. -/
theorem ofPools_le {f : Pool → Nat} {g : InputClass → Nat}
    (h : ∀ x, f x ≤ g (notes x)) : ∀ k, ofPools f 0 k ≤ g k :=
  of_notes_of_pool?_eq_none (P := fun j => ofPools f 0 j ≤ g j) h fun _ hp => by
    rw [ofPools_of_pool?_eq_none f 0 hp]
    exact Nat.zero_le _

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
