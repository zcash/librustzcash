import InputSelection.Basic

/-!
# Closure states and their rules

This module defines the closure states of a value pool and their order by strictness,
what a transaction does in one value pool (`PoolUsage`), the rule of each closure state,
assignments of closure states to the value pools (`PoolClosures`), and the value pools of a set in
one closure state (`PoolClosures.poolsIn`).
-/

namespace InputSelection

/-! ## Closure states -/

/-- The closure state of a value pool at the target height of a transaction. The four
states, from the least strict to the strictest, are open, the first stage of closure,
the second stage of closure, and not active. A value pool is closed when its state is
the first or the second stage of closure. A transaction can spend the notes of a value
pool in each of the first three states. -/
inductive Closure where
  /-- Open: the value pool is not closed. No condition applies to a transaction in the
  value pool. -/
  | notClosed
  /-- The first stage of closure. The outputs of a transaction in the value pool must be
  worth zero, or strictly less than the spends of the transaction in the value pool. -/
  | firstStage
  /-- The second stage of closure. A transaction must have no output in the value pool,
  also none of the value zero. -/
  | secondStage
  /-- Not active. A transaction must have no spend and no output in the value pool. A
  value pool is in this state before the network upgrade that introduces the value pool,
  and from the network upgrade at which the consensus rules permit neither spends from
  the value pool nor outputs in the value pool. -/
  | notActive
  deriving DecidableEq, Repr

namespace Closure

/-- The position of a closure state in the order by strictness. The argument is the
closure state. The result is 0 for open, 1 for the first stage of closure, 2 for the
second stage of closure, and 3 for not active. -/
def rank : Closure → Nat
  | notClosed => 0
  | firstStage => 1
  | secondStage => 2
  | notActive => 3

/-- The order by strictness of closure states. `a ≤ b` holds when the state `b` is at
least as strict as the state `a`, that is, when the rank of `a` is at most the rank of
`b`. -/
instance : LE Closure := ⟨fun a b => a.rank ≤ b.rank⟩

/-- `a ≤ b` holds exactly when the rank of `a` is at most the rank of `b`. -/
theorem le_iff_rank_le (a b : Closure) : a ≤ b ↔ a.rank ≤ b.rank :=
  Iff.rfl

/-- The order by strictness of closure states is decidable. -/
instance (a b : Closure) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.rank ≤ b.rank))

/-- The order by strictness is reflexive. -/
theorem le_refl (a : Closure) : a ≤ a :=
  Nat.le_refl a.rank

/-- The order by strictness is transitive. -/
theorem le_trans {a b c : Closure} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  Nat.le_trans hab hbc

/-- Two closure states with the same rank are equal. -/
theorem rank_injective {a b : Closure} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp [rank] at h ⊢

/-- The order by strictness is antisymmetric. -/
theorem le_antisymm {a b : Closure} (hab : a ≤ b) (hba : b ≤ a) : a = b :=
  rank_injective (Nat.le_antisymm hab hba)

/-- The order by strictness is total. -/
theorem le_total (a b : Closure) : a ≤ b ∨ b ≤ a :=
  Nat.le_total a.rank b.rank

/-- `max a b` is `b` when `b` is at least as strict as `a`, and `a` otherwise. -/
instance : Max Closure := maxOfLe

/-- The stricter of two closure states. The arguments `a` and `b` are the two closure
states. The result is `b` when `b` is at least as strict as `a`, and `a` otherwise. A
wallet uses this function to combine the closure state that its caller supplies with the
closure state under the consensus rules. -/
def stricter (a b : Closure) : Closure :=
  if a ≤ b then b else a

/-- The stricter of two closure states is their maximum in the order by strictness. -/
theorem stricter_eq_max (a b : Closure) : stricter a b = max a b :=
  rfl

/-- The stricter of two closure states is at least as strict as the first state. -/
theorem le_stricter_left (a b : Closure) : a ≤ stricter a b := by
  cases a <;> cases b <;> decide

/-- The stricter of two closure states is at least as strict as the second state. -/
theorem le_stricter_right (a b : Closure) : b ≤ stricter a b := by
  cases a <;> cases b <;> decide

/-- If a closure state `c` is at least as strict as each of the states `a` and `b`, then
`c` is at least as strict as the stricter of `a` and `b`. -/
theorem stricter_le {a b c : Closure} (hac : a ≤ c) (hbc : b ≤ c) : stricter a b ≤ c := by
  unfold stricter
  split
  · exact hbc
  · exact hac

end Closure

/-! ## What a transaction does in one value pool -/

/-- What a transaction does in one value pool: the number and the value of its spends there, the
number of its inputs from outside the value pool, and the number and the value of its outputs there.
An input from outside the value pool is a transparent input or a spend of a note of another value
pool. An output here is a payment or a change output. Dummy spends and dummy outputs are not
counted. -/
structure PoolUsage where
  /-- The number of notes of the value pool that the transaction spends. -/
  spendCount : Nat
  /-- The total value of the notes of the value pool that the transaction spends. -/
  spendValue : Nat
  /-- The number of inputs of the transaction from outside the value pool. -/
  outsideCount : Nat
  /-- The number of outputs that the transaction creates in the value pool. -/
  outputCount : Nat
  /-- The total value of the outputs that the transaction creates in the value pool. -/
  outputValue : Nat
  deriving DecidableEq, Repr

/-- `u` is consistent when an output count of zero comes with an output value of zero. -/
def PoolUsage.Consistent (u : PoolUsage) : Prop :=
  u.outputCount = 0 → u.outputValue = 0

/-! ## The rule of a closure state -/

namespace Closure

/-- The rule of a closure state, for what a transaction does in one value pool. The argument `u`
gives the spends and the outputs of the transaction in the value pool, and the number of its inputs
from outside the value pool. The rule is:

* open: no condition;
* first stage of closure: the outputs are worth zero, or strictly less than the spends; and the
  number of outputs is zero, or the number of inputs from outside the value pool is zero. An output
  of the value zero counts as an output;
* second stage of closure: the number of outputs is zero;
* not active: the number of spends is zero and the number of outputs is zero. -/
def Rule : Closure → PoolUsage → Prop
  | notClosed, _ => True
  | firstStage, u =>
    (u.outputValue = 0 ∨ u.outputValue < u.spendValue) ∧ (u.outputCount = 0 ∨ u.outsideCount = 0)
  | secondStage, u => u.outputCount = 0
  | notActive, u => u.spendCount = 0 ∧ u.outputCount = 0

/-- The rule of a closure state is decidable. The instance is defined by cases on the
closure state, so `decide` can evaluate it. -/
instance instDecidableRule : (c : Closure) → (u : PoolUsage) → Decidable (Rule c u)
  | notClosed, _ => instDecidableTrue
  | firstStage, u =>
    inferInstanceAs (Decidable ((u.outputValue = 0 ∨ u.outputValue < u.spendValue) ∧
      (u.outputCount = 0 ∨ u.outsideCount = 0)))
  | secondStage, u => inferInstanceAs (Decidable (u.outputCount = 0))
  | notActive, u => inferInstanceAs (Decidable (u.spendCount = 0 ∧ u.outputCount = 0))

/-- The rule of an open value pool holds for every `u`. -/
@[simp]
theorem rule_notClosed (u : PoolUsage) : notClosed.Rule u :=
  trivial

/-- If the rule of the state "not active" holds for `u`, then the rule of the second
stage of closure holds for `u`. -/
theorem rule_secondStage_of_notActive {u : PoolUsage} (h : notActive.Rule u) :
    secondStage.Rule u := by
  simp only [Rule] at h ⊢
  exact h.2

/-- If `u` is consistent and the rule of the second stage of closure holds for `u`, then
the rule of the first stage of closure holds for `u`. -/
theorem rule_firstStage_of_secondStage {u : PoolUsage} (hcons : u.Consistent)
    (h : secondStage.Rule u) : firstStage.Rule u :=
  ⟨Or.inl (hcons h), Or.inl h⟩

/-- The rule of a closure state implies the rule of every less strict closure state. Let
`u` be consistent. If the rule of a closure state `b` holds for `u`, then the rule of
every closure state `a` with `a ≤ b` holds for `u`. -/
theorem rule_of_le {a b : Closure} {u : PoolUsage} (hle : a ≤ b) (hcons : u.Consistent)
    (h : b.Rule u) : a.Rule u := by
  cases a with
  | notClosed => exact rule_notClosed u
  | firstStage =>
    cases b with
    | notClosed => exact absurd hle (by decide)
    | firstStage => exact h
    | secondStage => exact rule_firstStage_of_secondStage hcons h
    | notActive =>
      exact rule_firstStage_of_secondStage hcons (rule_secondStage_of_notActive h)
  | secondStage =>
    cases b with
    | notClosed => exact absurd hle (by decide)
    | firstStage => exact absurd hle (by decide)
    | secondStage => exact h
    | notActive => exact rule_secondStage_of_notActive h
  | notActive =>
    cases b with
    | notActive => exact h
    | _ => exact absurd hle (by decide)

/-- If the rule of a closure state `c` holds for `u`, and `v` is at most the value of the outputs of
`u`, then the rule of `c` holds for `u` with the value of the outputs replaced by `v`. The other
numbers of `u` are the same: those of the spends, of the inputs from outside the value pool and of
the outputs, and the value of the spends. -/
theorem rule_of_outputValue_le {c : Closure} {u : PoolUsage} {v : Nat} (h : c.Rule u)
    (hle : v ≤ u.outputValue) : c.Rule { u with outputValue := v } := by
  cases c with
  | notClosed => trivial
  | firstStage =>
    simp only [Rule] at h ⊢
    omega
  | secondStage =>
    simp only [Rule] at h ⊢
    omega
  | notActive =>
    simp only [Rule] at h ⊢
    omega

/-- If the rule of the first stage of closure holds, then the outputs are worth at most
the spends. "Outputs worth at most the spends" is the condition that ZIP 219 specifies
for the Sapling value pool, which allows the two values to be equal. -/
theorem outputs_le_spends_of_firstStage {u : PoolUsage} (h : firstStage.Rule u) :
    u.outputValue ≤ u.spendValue := by
  simp only [Rule] at h
  omega

end Closure

/-! ## Closure states of all the value pools -/

/-- An assignment of closure states: one closure state for each value pool. -/
abbrev PoolClosures := Pool → Closure

namespace PoolClosures

/-- The pointwise order by strictness of assignments. `a ≤ b` holds when, for every value
pool, the state that `b` assigns is at least as strict as the state that `a` assigns. -/
instance : LE PoolClosures := ⟨fun a b => ∀ p, a p ≤ b p⟩

/-- `a ≤ b` holds exactly when `a p ≤ b p` for every value pool `p`. -/
theorem le_iff (a b : PoolClosures) : a ≤ b ↔ ∀ p, a p ≤ b p :=
  Iff.rfl

/-- The pointwise order of assignments is decidable. -/
instance (a b : PoolClosures) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (∀ p, a p ≤ b p))

/-- Equality of assignments is decidable. Two assignments are equal exactly when they
assign the same state to each value pool. -/
instance : DecidableEq PoolClosures := fun a b =>
  decidable_of_iff (∀ p, a p = b p) ⟨funext, fun h _ => h ▸ rfl⟩

/-- The pointwise order of assignments is reflexive. -/
theorem le_refl (a : PoolClosures) : a ≤ a :=
  fun p => Closure.le_refl (a p)

/-- The pointwise order of assignments is transitive. -/
theorem le_trans {a b c : PoolClosures} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  fun p => Closure.le_trans (hab p) (hbc p)

/-- The pointwise order of assignments is antisymmetric. -/
theorem le_antisymm {a b : PoolClosures} (hab : a ≤ b) (hba : b ≤ a) : a = b :=
  funext fun p => Closure.le_antisymm (hab p) (hba p)

/-- The pointwise stricter of two assignments. The arguments `a` and `b` are the two
assignments. The result assigns to each value pool the stricter of the state under `a`
and the state under `b`. -/
def stricter (a b : PoolClosures) : PoolClosures :=
  fun p => Closure.stricter (a p) (b p)

/-- The pointwise stricter of two assignments is at least as strict as the first
assignment. -/
theorem le_stricter_left (a b : PoolClosures) : a ≤ stricter a b :=
  fun p => Closure.le_stricter_left (a p) (b p)

/-- The pointwise stricter of two assignments is at least as strict as the second
assignment. -/
theorem le_stricter_right (a b : PoolClosures) : b ≤ stricter a b :=
  fun p => Closure.le_stricter_right (a p) (b p)

/-- If an assignment `c` is at least as strict as each of the assignments `a` and `b`,
then `c` is at least as strict as the pointwise stricter of `a` and `b`. -/
theorem stricter_le {a b c : PoolClosures} (hac : a ≤ c) (hbc : b ≤ c) :
    stricter a b ≤ c :=
  fun p => Closure.stricter_le (hac p) (hbc p)

/-- The value pools of a set in one closure state, in the reverse of the pool order. The argument
`closures` is the assignment of closure states, `state` is the closure state, and `U` is the set.
The result holds each value pool `x` with `U x = true` and `closures x = state` once, and the value
pool that comes last in the pool order is first. -/
def poolsIn (closures : PoolClosures) (state : Closure) (U : PoolSet) : List Pool :=
  (U.members.filter fun x => decide (closures x = state)).reverse

/-- The value pool `x` is an element of `closures.poolsIn state U` exactly when `x` is in `U` and
`closures x = state`. -/
theorem mem_poolsIn_iff {closures : PoolClosures} {state : Closure} {U : PoolSet} {x : Pool} :
    x ∈ closures.poolsIn state U ↔ U x = true ∧ closures x = state := by
  rw [poolsIn, List.mem_reverse, List.mem_filter, PoolSet.mem_members_iff, decide_eq_true_iff]

end PoolClosures

end InputSelection
