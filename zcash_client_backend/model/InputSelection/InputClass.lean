import InputSelection.Basic
import InputSelection.ListSum

/-!
# Input classes

This module defines the kinds of transparent output, the size of a P2PKH output, the size slots, the
transparent input classes with the weight of an input byte of a class
(`TransparentClass.byteWeight`, with its value 1 for the weight 1 in
`TransparentClass.byteWeight_one`), the input classes with their list, the transparent input class
of an input class (`InputClass.transparent?`) with the lemmas on the input classes without a value
pool (`InputClass.pool?_eq_none_iff`, `InputClass.pool?_eq_none_of_any_transparent?`), on a test of
the transparent input class (`InputClass.exists_any_transparent?_iff`) and on unequal input classes
(`InputClass.notes_ne_transparent`, `InputClass.transparent_ne_transparent`), whether an input class
holds coinbase outputs or post-quantum outputs (`InputClass.isCoinbase`,
`InputClass.isPostQuantum`), and the functions on the input classes from a function on the value
pools and a function on the transparent input classes (`InputClass.ofParts`) and from a function on
the value pools alone (`InputClass.ofPools`).

An input class is a set of inputs of a transaction. The layout of a transaction depends on its
inputs only through the number of inputs in each input class. The input classes are the notes of
each value pool and the transparent input classes. A transparent input class is the transparent
outputs of one kind, one size slot and one coinbase status.

No other model module names a particular input class, a kind of transparent output or a size slot
in code, or does case analysis on an input class, with one exception: the module `TransparentChange`
names the kind `postQuantum`.
-/

namespace InputSelection

/-! ## Transparent input classes -/

/-- The kind of a transparent output: a legacy output, or a post-quantum output. -/
inductive TransparentKind where
  /-- A legacy output: an output to a P2PKH or a P2SH address. -/
  | legacy
  /-- A post-quantum output: an output to a post-quantum P2SH receiver of ZIP 273. -/
  | postQuantum
  deriving DecidableEq, Repr

/-- Whether the wallet spends the outputs of a kind before notes. The argument is the kind. The
result is `true` for legacy outputs, and `false` for post-quantum outputs: a payment spends legacy
outputs first, then notes, and then post-quantum outputs. -/
def TransparentKind.beforeNotes : TransparentKind → Bool
  | .legacy => true
  | .postQuantum => false

/-- The serialized size in bytes of a P2PKH output: 34 (`P2PKH_STANDARD_OUTPUT_SIZE`). -/
def p2pkhOutputSize : Nat := 34

/-- The number of size slots of each kind of transparent output: 2. Each size slot stands for one
serialized input size. The model has two size slots for each kind; each size slot has one
transparent input class for each coinbase status. A set of outputs with more than two input sizes of
one kind at one transaction version is outside the model. No theorem depends on this number. -/
def sizeSlotCount : Nat := 2

/-- A size slot: a number less than `sizeSlotCount`. For one transaction version, the wallet assigns
each input size of a kind of transparent output to one size slot of that kind. All outputs of one
kind and one input size are in that slot, for both coinbase statuses, and two different input sizes
of one kind are in two different slots. The wallet builds no candidate with an input in a
transparent input class of a size slot to which it assigns no output. -/
abbrev SizeSlot := Fin sizeSlotCount

/-- A transparent input class: the transparent outputs of one kind, one size slot and one coinbase
status. For one transaction version, the outputs of a class are the outputs of its kind and its
coinbase status whose input size the wallet assigns to its size slot (`SizeSlot`). -/
structure TransparentClass where
  /-- The kind of the outputs of the class. -/
  kind : TransparentKind
  /-- The size slot of the outputs of the class. -/
  slot : SizeSlot
  /-- The coinbase status of the outputs of the class, as storage records it: `true` for the outputs
  that storage classifies as outputs of a coinbase transaction, and `false` for every other output,
  also for an output whose coinbase status storage does not know. -/
  coinbase : Bool
  deriving DecidableEq, Repr

namespace TransparentClass

/-- The list of all transparent input classes: for each kind, legacy first, for each size slot in
increasing order, the class with the coinbase status `false` and then the class with the coinbase
status `true`. -/
def all : List TransparentClass :=
  [TransparentKind.legacy, .postQuantum].flatMap fun kind =>
    (List.finRange sizeSlotCount).flatMap fun slot =>
      [false, true].map fun coinbase => { kind := kind, slot := slot, coinbase := coinbase }

/-- Every transparent input class occurs in `TransparentClass.all`. -/
theorem mem_all (t : TransparentClass) : t ∈ all := by
  obtain ⟨kind, slot, coinbase⟩ := t
  refine List.mem_flatMap.mpr ⟨kind, by cases kind <;> decide, List.mem_flatMap.mpr
    ⟨slot, List.mem_finRange slot, List.mem_map.mpr ⟨coinbase, by cases coinbase <;> decide, rfl⟩⟩⟩

/-- `TransparentClass.all` lists each transparent input class once. -/
theorem all_nodup : all.Nodup := by
  refine List.pairwise_flatMap.mpr ⟨fun kind _ => List.pairwise_flatMap.mpr
    ⟨fun slot _ => List.Pairwise.map (R := fun a b : Bool => a ≠ b) _
      (fun _ _ hne heq => hne (congrArg coinbase heq)) (by decide),
      (List.nodup_finRange sizeSlotCount).imp fun hne a ha b hb heq => ?_⟩, ?_⟩
  · obtain ⟨_, _, rfl⟩ := List.mem_map.mp ha
    obtain ⟨_, _, rfl⟩ := List.mem_map.mp hb
    exact hne (congrArg slot heq)
  · refine List.Pairwise.imp (fun hne a ha b hb heq => ?_) (by decide : [TransparentKind.legacy,
      .postQuantum].Nodup)
    obtain ⟨_, _, ha'⟩ := List.mem_flatMap.mp ha
    obtain ⟨_, _, hb'⟩ := List.mem_flatMap.mp hb
    obtain ⟨_, _, rfl⟩ := List.mem_map.mp ha'
    obtain ⟨_, _, rfl⟩ := List.mem_map.mp hb'
    exact hne (congrArg kind heq)

/-- The weight of an input byte of a transparent input class. The argument `legacyByteWeight` is the
number of post-quantum input bytes that count as one legacy input byte, and `t` is the class. The
result is `legacyByteWeight` for a legacy class and 1 for a post-quantum class. -/
def byteWeight (legacyByteWeight : Nat) (t : TransparentClass) : Nat :=
  match t.kind with
  | .legacy => legacyByteWeight
  | .postQuantum => 1

/-- With the weight 1, every transparent input class has the byte weight 1: `t.byteWeight 1 = 1`
for every transparent input class `t`. -/
theorem byteWeight_one (t : TransparentClass) : t.byteWeight 1 = 1 := by
  unfold byteWeight
  cases t.kind <;> rfl

end TransparentClass

/-! ## Input classes -/

/-- An input class: a set of inputs of a transaction. The layout of a transaction depends on its
inputs only through the number of inputs in each input class. An input class is the notes of one
value pool, or a transparent input class. -/
inductive InputClass where
  /-- The notes of the value pool `pool`. -/
  | notes (pool : Pool)
  /-- The transparent input class `cls`. -/
  | transparent (cls : TransparentClass)
  deriving DecidableEq, Repr

namespace InputClass

/-- The value pool of an input class. The argument `k` is the input class. The result is `some x`
for the notes of the value pool `x`, and `none` for a transparent input class. -/
def pool? : InputClass → Option Pool
  | notes x => some x
  | transparent _ => none

/-- The transparent input class of an input class. The argument `k` is the input class. The result
is `some t` for the transparent input class `t`, and `none` for the notes of a value pool. -/
def transparent? : InputClass → Option TransparentClass
  | notes _ => none
  | transparent t => some t

/-- Whether an input class holds coinbase outputs. The argument `k` is the input class. The result
is `true` when `k` is a transparent input class with the coinbase status `true`, and `false`
otherwise. -/
def isCoinbase (k : InputClass) : Bool :=
  k.transparent?.any TransparentClass.coinbase

/-- Whether an input class holds post-quantum outputs. The argument `k` is the input class. The
result is `true` when `k` is a transparent input class of the kind `postQuantum`, and `false`
otherwise. -/
def isPostQuantum (k : InputClass) : Bool :=
  k.transparent?.any fun t => decide (t.kind = .postQuantum)

/-- The list of all input classes: the notes of each value pool, in the pool order, and then the
transparent input classes, in the order of `TransparentClass.all`. -/
def all : List InputClass := Pool.all.map notes ++ TransparentClass.all.map transparent

/-- Every input class occurs in `InputClass.all`. -/
theorem mem_all (k : InputClass) : k ∈ all := by
  cases k with
  | notes x => exact List.mem_append_left _ (List.mem_map.mpr ⟨x, Pool.mem_all x, rfl⟩)
  | transparent t =>
    exact List.mem_append_right _ (List.mem_map.mpr ⟨t, TransparentClass.mem_all t, rfl⟩)

/-- `InputClass.all` lists each input class once. -/
theorem all_nodup : all.Nodup := by
  refine List.nodup_append.mpr ⟨List.Pairwise.map notes (fun _ _ hne heq => hne (notes.inj heq))
    Pool.all_nodup, List.Pairwise.map transparent
      (fun _ _ hne heq => hne (transparent.inj heq)) TransparentClass.all_nodup, ?_⟩
  intro a ha b hb heq
  obtain ⟨_, _, rfl⟩ := List.mem_map.mp ha
  obtain ⟨_, _, rfl⟩ := List.mem_map.mp hb
  nomatch heq

/-- An input class whose value pool is `x` is the notes of `x`: if `k.pool? = some x`, then
`k = notes x`. -/
theorem eq_notes_of_pool?_eq_some {k : InputClass} {x : Pool} (h : k.pool? = some x) : k =
    notes x := by
  cases k with
  | notes y =>
    cases h
    rfl
  | transparent _ => nomatch h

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

/-- A predicate on the input classes holds for every input class when it holds for the notes of
every value pool and for every transparent input class. The argument `k` is the input class. If
`P (notes x)` holds for every value pool `x`, and `P (transparent t)` holds for every transparent
input class `t`, then `P k` holds. -/
theorem of_notes_of_transparent {P : InputClass → Prop} (hnotes : ∀ x, P (notes x))
    (htransparent : ∀ t, P (transparent t)) (k : InputClass) : P k :=
  match k with
  | notes x => hnotes x
  | transparent t => htransparent t

/-- An input class has no value pool exactly when it is a transparent input class:
`k.pool? = none ↔ ∃ t, k = transparent t`. -/
theorem pool?_eq_none_iff (k : InputClass) : k.pool? = none ↔ ∃ t, k = transparent t := by
  cases k with
  | notes x =>
    constructor
    · intro h
      nomatch h
    · intro ⟨_, h⟩
      nomatch h
  | transparent t => exact ⟨fun _ => ⟨t, rfl⟩, fun _ => rfl⟩

/-- An input class whose transparent input class satisfies a test has no value pool. The argument
`p` is the test, a function on the transparent input classes. If `k.transparent?.any p = true`, then
`k.pool? = none`. The functions `InputClass.isCoinbase` and `InputClass.isPostQuantum` have this
form, each for its own test. -/
theorem pool?_eq_none_of_any_transparent? {k : InputClass} {p : TransparentClass → Bool}
    (h : k.transparent?.any p = true) : k.pool? = none :=
  match k, h with
  | transparent _, _ => rfl

/-- Some input class has a property, and its transparent input class satisfies a test, exactly when
some transparent input class has the property and satisfies the test. The argument `P` is the
property, a predicate on the input classes, and `p` is the test, a function on the transparent input
classes. The notes of a value pool satisfy no such test. The functions `InputClass.isCoinbase` and
`InputClass.isPostQuantum` have the form `k.transparent?.any p`, each for its own test. -/
theorem exists_any_transparent?_iff {P : InputClass → Prop} {p : TransparentClass → Bool} :
    (∃ k, P k ∧ k.transparent?.any p = true) ↔ ∃ t, P (.transparent t) ∧ p t = true := by
  constructor
  · intro ⟨k, hk, hp⟩
    cases k with
    | notes x => nomatch hp
    | transparent t => exact ⟨t, hk, hp⟩
  · intro ⟨t, ht, hp⟩
    exact ⟨.transparent t, ht, hp⟩

/-- The notes of a value pool are not a transparent input class: `notes x ≠ transparent t`. -/
theorem notes_ne_transparent (x : Pool) (t : TransparentClass) : notes x ≠ transparent t :=
  fun h => nomatch h

/-- Two different transparent input classes are different input classes: if `u ≠ t`, then
`transparent u ≠ transparent t`. -/
theorem transparent_ne_transparent {t u : TransparentClass} (h : u ≠ t) :
    transparent u ≠ transparent t :=
  fun heq => h (transparent.inj heq)

/-- An input class without a value pool is not the notes of a value pool: if `k.pool? = none`, then
`k ≠ notes x` for every value pool `x`. -/
theorem ne_notes_of_pool?_eq_none {k : InputClass} (hk : k.pool? = none) (x : Pool) :
    k ≠ notes x := fun heq => by
  rw [heq] at hk
  nomatch hk

/-- The notes of two different value pools are different input classes: if `y ≠ x`, then
`notes y ≠ notes x`. -/
theorem notes_ne_notes {x y : Pool} (h : y ≠ x) : notes y ≠ notes x :=
  fun heq => h (notes.inj heq)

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

/-- The function on the input classes from a function on the value pools and a function on the
transparent input classes. The argument `f` is a function on the value pools, and `g` is a function
on the transparent input classes. The result has the value `f x` at the notes of each value pool
`x`, and the value `g t` at each transparent input class `t`. -/
def ofParts {α : Type} (f : Pool → α) (g : TransparentClass → α) : InputClass → α
  | notes x => f x
  | transparent t => g t

/-- If two functions on the value pools agree at every value pool other than `x`, then the functions
on the input classes from them and one function `h` on the transparent input classes agree at every
input class other than the notes of `x`: if `f y = g y` for every `y ≠ x`, and `k ≠ notes x`, then
`ofParts f h k = ofParts g h k`. -/
theorem ofParts_eq_of_ne {α : Type} {f g : Pool → α} {x : Pool} (hfg : ∀ y, y ≠ x → f y = g y)
    (h : TransparentClass → α) {k : InputClass} (hk : k ≠ notes x) :
    ofParts f h k = ofParts g h k := by
  cases k with
  | notes y => exact hfg y fun hyx => hk (congrArg notes hyx)
  | transparent t => rfl

/-- If two functions on the transparent input classes agree at every class other than `t`, then the
functions on the input classes from one function `f` on the value pools and from them agree at every
input class other than `transparent t`: if `g u = h u` for every `u ≠ t`, and `k ≠ transparent t`,
then `ofParts f g k = ofParts f h k`. -/
theorem ofParts_eq_of_ne_transparent {α : Type} (f : Pool → α) {g h : TransparentClass → α}
    {t : TransparentClass} (hgh : ∀ u, u ≠ t → g u = h u) {k : InputClass}
    (hk : k ≠ transparent t) : ofParts f g k = ofParts f h k := by
  cases k with
  | notes x => rfl
  | transparent u => exact hgh u fun hut => hk (congrArg transparent hut)

/-- The functions on the input classes from two functions `f` and `g` on the value pools and one
function `h` on the transparent input classes agree at every input class without a value pool: if
`k.pool? = none`, then `ofParts f h k = ofParts g h k`. -/
theorem ofParts_eq_of_pool?_eq_none {α : Type} (f g : Pool → α) (h : TransparentClass → α)
    {k : InputClass} (hk : k.pool? = none) : ofParts f h k = ofParts g h k := by
  obtain ⟨t, rfl⟩ := (pool?_eq_none_iff k).mp hk
  rfl

/-- Let `f x ≤ h (notes x)` at every value pool `x`, and `g t ≤ h (transparent t)` at every
transparent input class `t`. Then `InputClass.ofParts f g` is at most `h` at every input class. -/
theorem ofParts_le {f : Pool → Nat} {g : TransparentClass → Nat} {h : InputClass → Nat}
    (hnotes : ∀ x, f x ≤ h (notes x)) (htransparent : ∀ t, g t ≤ h (transparent t)) :
    ∀ k, ofParts f g k ≤ h k
  | notes x => hnotes x
  | transparent t => htransparent t

/-- Let `f x ≤ g x` at every value pool `x`, and let `h` be a function on the transparent input
classes. Then `InputClass.ofParts f h` is at most `InputClass.ofParts g h` at every input class. -/
theorem ofParts_le_ofParts {f g : Pool → Nat} (hfg : ∀ x, f x ≤ g x) (h : TransparentClass → Nat) :
    ∀ k, ofParts f h k ≤ ofParts g h k
  | notes x => hfg x
  | transparent _ => Nat.le_refl _

/-- The sum of `InputClass.ofParts f g` over the list of all input classes is the sum of `f` over
the list of all value pools plus the sum of `g` over the list of all transparent input classes. -/
theorem sum_map_all_ofParts (f : Pool → Nat) (g : TransparentClass → Nat) :
    (all.map (ofParts f g)).sum = (Pool.all.map f).sum + (TransparentClass.all.map g).sum := by
  rw [all, List.map_append, List.sum_append, List.map_map, List.map_map]
  rfl

/-- The function on the input classes from a function on the value pools. The argument `f` is a
function on the value pools, and `other` is a value. The result has the value `f x` at the notes of
each value pool `x`, and the value `other` at every other input class: `InputClass.ofParts` with the
constant function `other` on the transparent input classes. -/
def ofPools {α : Type} (f : Pool → α) (other : α) : InputClass → α :=
  ofParts f fun _ => other

/-- `InputClass.ofPools f other` has the value `other` at an input class without a value pool. -/
theorem ofPools_of_pool?_eq_none {α : Type} (f : Pool → α) (other : α) {k : InputClass}
    (hk : k.pool? = none) : ofPools f other k = other := by
  obtain ⟨t, rfl⟩ := (pool?_eq_none_iff k).mp hk
  rfl

end InputClass

end InputSelection
