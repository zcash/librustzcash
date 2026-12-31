import InputSelection.SearchContext

/-!
# Attempts

This module defines an attempt (`Attempt`), the attempts of a round for given value pools, before
the test of their change modes (`Attempt.paymentPool?`, `Attempt.generalAttempts`), the source
summary of the candidates of an attempt (`Attempt.sourceSummary`), and the candidates of an attempt
without a note (`Attempt.candidatesWithoutNotes`).

The module holds these theorems:

* the attempts of the two functions (`Attempt.mem_toList_paymentPool?_iff`,
  `Attempt.mem_generalAttempts_iff`), their kinds (`Attempt.kind_of_mem_toList_paymentPool?`,
  `Attempt.kind_of_mem_generalAttempts`), and the attempts of the kind `general` in the increasing
  order of the number of their source value pools (`Attempt.pairwise_card_generalAttempts`);
* a candidate with the source value pools of an attempt and with the transparent outputs that every
  candidate of the attempt spends has the source summary of the attempt
  (`Attempt.sourceSummary_ofNotes`);
* the facts of the source summary of an attempt agree (`Attempt.factsAgree_sourceSummary`).

The rounds of a request and the list of its attempts are in the module `Rounds`. No definition or
theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Attempts -/

/-- An attempt: one try of the wallet during input selection. The structure holds the source
value pools of the attempt (`sources`), its lock classes (`locks`), its kind (`kind`), and the
transparent outputs that every candidate of the attempt spends (`outputs`). The change mode is not
part of an attempt. Two attempts can have the same source value pools and lock classes and differ in
their kind. -/
@[ext]
structure Attempt where
  /-- The source value pools of the attempt. -/
  sources : PoolSet
  /-- The lock classes of the attempt. -/
  locks : AttemptLocks
  /-- The kind of the attempt. -/
  kind : AttemptKind
  /-- The transparent outputs that every candidate of the attempt spends. The default is the empty
  list: the candidates of the attempt spend no transparent output. -/
  outputs : List SpendableOutput := []

namespace Attempt

/-- Equality of attempts is decidable. Two attempts are equal exactly when they have the same source
value pools, the same lock classes, the same kind and the same transparent outputs. The instance is
the conjunction of the equalities of the four fields. A derived instance would cast along the proof
of `a.sources = b.sources`. For two sets of value pools that are equal only value pool by value
pool, that proof does not reduce, so `decide` could not evaluate the derived instance. -/
instance : DecidableEq Attempt := fun a b =>
  decidable_of_iff
    (a.sources = b.sources ∧ a.locks = b.locks ∧ a.kind = b.kind ∧ a.outputs = b.outputs)
    (Attempt.ext_iff).symm

/-- The attempt of a round in the value pool of the payments, before the test of its change modes.
The argument `po` is the payouts of the request, `pools` is the set of the value pools with queries
that have an eligible note in the lock classes of the round, and `L` is the lock classes of the
round. When every payout of the request is a payment in the value pool `x` (`po.onePool? = some x`)
and `pools x = true`, the result is the attempt with the only source value pool `x`, the lock
classes `L` and the kind `paymentPool`. Otherwise the result is `none`. -/
def paymentPool? (po : Payouts) (pools : PoolSet) (L : AttemptLocks) : Option Attempt :=
  (po.onePool?.filter pools).map fun x =>
    { sources := PoolSet.single x, locks := L, kind := .paymentPool }

/-- The attempts of a round whose kind is `general`, before the test of their change modes. The
argument `pools` is the set of the value pools with queries that have an eligible note in the lock
classes of the round, `L` is the lock classes of the round, and `outputs` is the transparent outputs
that every candidate of these attempts spends, by default none. For each `k` from 1 to the number of
value pools of `pools`, in increasing order, the result has the attempt with the source value pools
`pools.firstPools k`, the lock classes `L`, the kind `general` and the outputs `outputs`. -/
def generalAttempts (pools : PoolSet) (L : AttemptLocks) (outputs : List SpendableOutput := []) :
    List Attempt :=
  (List.range pools.card).map fun k =>
    { sources := pools.firstPools (k + 1), locks := L, kind := .general, outputs := outputs }

/-- An attempt is the attempt of a round in the value pool of the payments exactly when every payout
is a payment in a value pool `x` of `pools`, and the attempt has the only source value pool `x`, the
lock classes `L` and the kind `paymentPool`. -/
theorem mem_toList_paymentPool?_iff (po : Payouts) (pools : PoolSet) (L : AttemptLocks)
    (a : Attempt) :
    a ∈ (paymentPool? po pools L).toList ↔
      ∃ x, po.InOnePool x ∧ pools x = true ∧
        a = { sources := PoolSet.single x, locks := L, kind := .paymentPool } := by
  rw [Option.mem_toList, paymentPool?, Option.map_eq_some_iff]
  constructor
  · intro ⟨x, hx, ha⟩
    obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp hx
    exact ⟨x, (po.onePool?_eq_some_iff x).mp h1, h2, ha.symm⟩
  · intro ⟨x, h1, h2, ha⟩
    exact ⟨x, Option.filter_eq_some_iff.mpr ⟨(po.onePool?_eq_some_iff x).mpr h1, h2⟩, ha.symm⟩

/-- An attempt is an attempt of a round with the kind `general` exactly when it has the source value
pools `pools.firstPools k` for some `k` from 1 to the number of value pools of `pools`, the lock
classes `L`, the kind `general` and the outputs `outputs`. -/
theorem mem_generalAttempts_iff (pools : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) (a : Attempt) :
    a ∈ generalAttempts pools L outputs ↔
      ∃ k, 1 ≤ k ∧ k ≤ pools.card ∧
        a = { sources := pools.firstPools k, locks := L, kind := .general
              outputs := outputs } := by
  rw [generalAttempts, List.mem_map]
  constructor
  · intro ⟨j, hj, ha⟩
    have hjlt := List.mem_range.mp hj
    exact ⟨j + 1, by omega, by omega, ha.symm⟩
  · intro ⟨k, hk1, hk2, ha⟩
    refine ⟨k - 1, List.mem_range.mpr (by omega), ?_⟩
    rw [ha, Nat.sub_add_cancel hk1]

/-- The attempt of a round in the value pool of the payments has the kind `paymentPool`. -/
theorem kind_of_mem_toList_paymentPool? {po : Payouts} {pools : PoolSet}
    {L : AttemptLocks} {a : Attempt} (h : a ∈ (paymentPool? po pools L).toList) :
    a.kind = .paymentPool := by
  obtain ⟨_, _, _, rfl⟩ := (mem_toList_paymentPool?_iff po pools L a).mp h
  rfl

/-- An attempt of `generalAttempts pools L outputs` has the kind `general`. -/
theorem kind_of_mem_generalAttempts {pools : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput} {a : Attempt} (h : a ∈ generalAttempts pools L outputs) :
    a.kind = .general := by
  obtain ⟨_, _, _, rfl⟩ := (mem_generalAttempts_iff pools L outputs a).mp h
  rfl

/-- The attempts of `generalAttempts pools L outputs` come in the increasing order of the number of
their source value pools. -/
theorem pairwise_card_generalAttempts (pools : PoolSet) (L : AttemptLocks)
    (outputs : List SpendableOutput) :
    (generalAttempts pools L outputs).Pairwise (fun a b => a.sources.card < b.sources.card) := by
  rw [generalAttempts, List.pairwise_map]
  refine List.Pairwise.imp_of_mem ?_ List.pairwise_lt_range
  intro i j hi hj hij
  have hilt := List.mem_range.mp hi
  have hjlt := List.mem_range.mp hj
  show (pools.firstPools (i + 1)).card < (pools.firstPools (j + 1)).card
  rw [PoolSet.card_firstPools, PoolSet.card_firstPools]
  omega

/-- The source summary of the candidates of an attempt. The argument `a` is the attempt. The result
has the source value pools of `a`. Its field `transparent` is `true` exactly when `a.outputs` is not
empty. Its field `coinbase` is `true` exactly when some output of `a.outputs` has a class of
coinbase outputs, and its field `postQuantum` is `true` exactly when some output of `a.outputs` has
a post-quantum class. The change strategy lists the change modes of an attempt from its kind and
this summary. -/
def sourceSummary (a : Attempt) : SourceSummary :=
  { pools := a.sources
    transparent := !a.outputs.isEmpty
    coinbase := a.outputs.any fun o => (InputClass.transparent o.cls).isCoinbase
    postQuantum := a.outputs.any fun o => (InputClass.transparent o.cls).isPostQuantum }

/-- The facts of the source summary of the attempt `a` agree: with an output of a class of coinbase
outputs or of a post-quantum class among `a.outputs`, `a.sourceSummary` has a transparent source
class. -/
theorem factsAgree_sourceSummary (a : Attempt) : a.sourceSummary.FactsAgree :=
  SourceSummary.factsAgree_of_any _ _ _ _

/-- The source summary of an attempt without a transparent output is that of the notes of its source
value pools: if `a.outputs = []`, then `a.sourceSummary = .ofPools a.sources`. -/
theorem sourceSummary_of_outputs_eq_nil {a : Attempt} (h : a.outputs = []) :
    a.sourceSummary = .ofPools a.sources := by
  unfold sourceSummary
  rw [h]
  rfl

/-- A candidate with the source value pools of an attempt and with the transparent outputs that
every candidate of the attempt spends has the source summary of the attempt. Let the candidate of
the lists of notes `notes` and the outputs `a.outputs` have the source value pools of `a`. Then its
source summary is `a.sourceSummary`. -/
theorem sourceSummary_ofNotes {a : Attempt} {notes : Pool → List Note}
    (h : (Candidate.ofNotes notes a.outputs).sources = a.sources) :
    (Candidate.ofNotes notes a.outputs).sourceSummary = a.sourceSummary := by
  have hbit : ∀ p : TransparentClass → Bool,
      decide (∃ k, 0 < (Candidate.ofNotes notes a.outputs).counts k ∧
        k.transparent?.any p = true) = a.outputs.any fun o => p o.cls := by
    intro p
    rw [Bool.eq_iff_iff, decide_eq_true_iff, InputClass.exists_any_transparent?_iff,
      List.any_eq_true]
    constructor
    · intro ⟨t, ht, hp⟩
      obtain ⟨o, ho, rfl⟩ := (SpendableOutput.countIn_pos_iff a.outputs t).mp ht
      exact ⟨o, ho, hp⟩
    · intro ⟨o, ho, hp⟩
      exact ⟨o.cls, (SpendableOutput.countIn_pos_iff a.outputs o.cls).mpr ⟨o, ho, rfl⟩, hp⟩
  have htransparent : decide (∃ k, 0 < (Candidate.ofNotes notes a.outputs).counts k ∧
      k.pool? = none) = !a.outputs.isEmpty := by
    rw [Bool.eq_iff_iff, decide_eq_true_iff, Bool.not_eq_true',
      List.isEmpty_eq_false_iff_exists_mem]
    constructor
    · intro ⟨k, hpos, hk⟩
      obtain ⟨t, rfl⟩ := (InputClass.pool?_eq_none_iff k).mp hk
      obtain ⟨o, ho, _⟩ := (SpendableOutput.countIn_pos_iff a.outputs t).mp hpos
      exact ⟨o, ho⟩
    · intro ⟨o, ho⟩
      exact ⟨.transparent o.cls,
        (SpendableOutput.countIn_pos_iff a.outputs o.cls).mpr ⟨o, ho, rfl⟩, rfl⟩
  show SourceSummary.mk _ _ _ _ = SourceSummary.mk _ _ _ _
  rw [SourceSummary.mk.injEq]
  exact ⟨h, htransparent, hbit _, hbit _⟩

/-- The candidates of an attempt without a note. The argument `a` is the attempt. When every
candidate of `a` spends a transparent output (`a.outputs ≠ []`), the result holds the one list of
notes without a note in any value pool: its candidate holds the outputs `a.outputs` alone. When
`a.outputs = []`, the result is empty: the wallet evaluates no candidate without an input. -/
def candidatesWithoutNotes (a : Attempt) : List (Pool → List Note) :=
  if a.outputs = [] then [] else [fun _ => []]

/-- Notes are a candidate of `a` without a note exactly when `a.outputs ≠ []` and the notes are
empty in every value pool. -/
theorem mem_candidatesWithoutNotes_iff (a : Attempt) (notes : Pool → List Note) :
    notes ∈ a.candidatesWithoutNotes ↔ a.outputs ≠ [] ∧ notes = fun _ => [] := by
  unfold candidatesWithoutNotes
  by_cases h : a.outputs = []
  · rw [ite_eq_left h]
    exact ⟨fun hm => absurd hm List.not_mem_nil, fun hm => absurd h hm.1⟩
  · rw [ite_eq_right h, List.mem_singleton]
    exact ⟨fun hm => ⟨h, hm⟩, fun hm => hm.2⟩

end Attempt

end InputSelection
