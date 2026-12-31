import InputSelection.Candidate

/-!
# The source summary of a transaction

This module defines the source summary (`SourceSummary`): the source value pools, whether a source
class is a transparent input class, whether a source class holds coinbase outputs, and whether a
source class holds post-quantum outputs. A source class of a candidate is an input class with a
positive spend count. The list of change modes that a change strategy of this model lists is a
function of the source summary, and depends on nothing else about the source classes.

A source summary can have a value that no candidate has: no transparent source class, and also a
source class with coinbase outputs or with post-quantum outputs. The module defines the condition
that excludes such a value (`SourceSummary.FactsAgree`). It also defines when the notes of a value
pool are the only source class of a source summary (`SourceSummary.OnlySource`).

The module defines the source summary of the notes of a set of value pools
(`SourceSummary.ofPools`) and of a candidate (`Candidate.sourceSummary`). It holds these theorems:

* candidates with the same source classes have the same source summary
  (`Candidate.sourceSummary_eq_of_pos_iff`), and so have candidates with the same spend counts
  (`Candidate.sourceSummary_eq_of_counts_eq`) and a candidate with one more spend in a source class
  (`Candidate.sourceSummary_eq_of_counts_eq_addOne`);
* the source summary of a candidate of notes is that of the notes of its source value pools
  (`Candidate.NotesOnly.sourceSummary_eq`);
* the source summary of a candidate has no transparent source class exactly when the candidate is a
  candidate of notes (`Candidate.transparent_sourceSummary_eq_false_iff`);
* the facts of the source summary of a candidate agree (`Candidate.factsAgree_sourceSummary`);
* the notes of a value pool are the only source class of the source summary of a candidate exactly
  when the candidate has inputs of that class and of no other (`Candidate.onlySource_iff`). The sum
  of the spend counts of the other input classes is then 0
  (`Candidate.sumClassesExcept_counts_eq_zero_of_onlySource`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The source summary of a transaction: the source value pools, and three facts about the
transparent input classes among the source classes. A source class is an input class from which the
transaction spends at least one input. The list of a change strategy of this model depends on the
source classes only through the source summary. A value of this type need not be the source summary
of a transaction (`SourceSummary.FactsAgree`). -/
@[ext]
structure SourceSummary where
  /-- The source value pools: the value pools whose notes are a source class. -/
  pools : PoolSet
  /-- `true` when some source class is a transparent input class, of any kind and with either
  coinbase status, and `false` otherwise. -/
  transparent : Bool
  /-- `true` when some source class holds coinbase outputs (`InputClass.isCoinbase`), and `false`
  otherwise. -/
  coinbase : Bool
  /-- `true` when some source class holds post-quantum outputs (`InputClass.isPostQuantum`), and
  `false` otherwise. -/
  postQuantum : Bool

namespace SourceSummary

/-- The source summary of the notes of a set of value pools. The argument `U` is the set. The result
has the source value pools `U` and no transparent source class. So it has no source class with
coinbase outputs, and no source class with post-quantum outputs. -/
def ofPools (U : PoolSet) : SourceSummary :=
  { pools := U, transparent := false, coinbase := false, postQuantum := false }

/-- The facts of the source summary `src` about the transparent source classes agree: if `src` has a
source class with coinbase outputs or a source class with post-quantum outputs, then `src` has a
transparent source class. The facts of the source summary of a candidate, of an attempt and of a
potential attempt agree (`Candidate.factsAgree_sourceSummary`, `Attempt.factsAgree_sourceSummary`,
`PotentialAttempt.factsAgree_sourceSummary`). -/
def FactsAgree (src : SourceSummary) : Prop :=
  src.coinbase = true ∨ src.postQuantum = true → src.transparent = true

/-- `FactsAgree` is decidable. -/
instance (src : SourceSummary) : Decidable src.FactsAgree :=
  inferInstanceAs
    (Decidable (src.coinbase = true ∨ src.postQuantum = true → src.transparent = true))

/-- The facts of a source summary agree when they come from one list `l`: a transparent source class
exactly when `l` is not empty, a source class with coinbase outputs exactly when some element of `l`
satisfies the test `p`, and a source class with post-quantum outputs exactly when some element of
`l` satisfies the test `q`. The argument `U` is the set of the source value pools. -/
theorem factsAgree_of_any {α : Type} (U : PoolSet) (l : List α) (p q : α → Bool) :
    FactsAgree
      { pools := U, transparent := !l.isEmpty, coinbase := l.any p, postQuantum := l.any q } :=
  match l with
  | [] => fun h => h.elim (nomatch ·) (nomatch ·)
  | _ :: _ => fun _ => rfl

/-- The notes of the value pool `x` are the only source class of the source summary `src`: the set
of the source value pools of `src` is `x` alone, and `src` has no transparent source class. For the
source summary of a candidate, this holds exactly when the candidate has inputs of the notes of `x`
and of no other input class (`Candidate.onlySource_iff`). -/
def OnlySource (src : SourceSummary) (x : Pool) : Prop :=
  src.pools = PoolSet.single x ∧ src.transparent = false

/-- `OnlySource` is decidable. -/
instance (src : SourceSummary) (x : Pool) : Decidable (src.OnlySource x) :=
  inferInstanceAs (Decidable (src.pools = PoolSet.single x ∧ src.transparent = false))

/-- A value pool whose notes are the only source class is a source value pool: if
`src.OnlySource x`, then `src.pools x = true`. -/
theorem OnlySource.pools_eq_true {src : SourceSummary} {x : Pool} (h : src.OnlySource x) :
    src.pools x = true :=
  h.1 ▸ PoolSet.single_self x

/-- The notes of the value pool `x` are the only source class of the source summary of the notes of
`x` alone. -/
theorem onlySource_ofPools_single (x : Pool) : (ofPools (PoolSet.single x)).OnlySource x :=
  ⟨rfl, rfl⟩

/-- For a decidable predicate `P` on the source summaries, the statement "`P` holds for every source
summary" is decidable. The instance is the conjunction of `P` over the sets of value pools and the
values of the three Booleans, so `decide` can evaluate it. -/
instance decForall (P : SourceSummary → Prop) [DecidablePred P] : Decidable (∀ src, P src) :=
  decidable_of_iff (∀ (U : PoolSet) (t c q : Bool), P ⟨U, t, c, q⟩)
    ⟨fun h src => h src.pools src.transparent src.coinbase src.postQuantum,
      fun h U t c q => h ⟨U, t, c, q⟩⟩

end SourceSummary

/-- The source summary of a candidate. The argument `c` is the candidate. The result has the source
value pools `c.sources`. Its field `transparent` is `true` exactly when `0 < c.counts k` for some
input class `k` without a value pool, which is a transparent input class
(`InputClass.pool?_eq_none_iff`). Its field `coinbase` is `true` exactly when `0 < c.counts k` for
some input class `k` with coinbase outputs, and its field `postQuantum` is `true` exactly when
`0 < c.counts k` for some input class `k` with post-quantum outputs. -/
def Candidate.sourceSummary (c : Candidate) : SourceSummary :=
  { pools := c.sources
    transparent := decide (∃ k, 0 < c.counts k ∧ k.pool? = none)
    coinbase := decide (∃ k, 0 < c.counts k ∧ k.isCoinbase = true)
    postQuantum := decide (∃ k, 0 < c.counts k ∧ k.isPostQuantum = true) }

namespace Candidate

/-- The value pools of the source summary of the candidate `c` are the source value pools of `c`. -/
theorem pools_sourceSummary (c : Candidate) : c.sourceSummary.pools = c.sources :=
  rfl

/-- Candidates with the same source classes have the same source summary. Let `0 < c.counts k` hold
exactly when `0 < c'.counts k` holds, for every input class `k`. Then
`c.sourceSummary = c'.sourceSummary`. -/
theorem sourceSummary_eq_of_pos_iff {c c' : Candidate}
    (h : ∀ k, 0 < c.counts k ↔ 0 < c'.counts k) : c.sourceSummary = c'.sourceSummary := by
  have hs : c.sources = c'.sources := funext fun x => decide_eq_decide.mpr (h (.notes x))
  simp only [sourceSummary, hs, h]

/-- Candidates with the same spend counts have the same source summary: if `c.counts = c'.counts`,
then `c.sourceSummary = c'.sourceSummary`. -/
theorem sourceSummary_eq_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts) :
    c.sourceSummary = c'.sourceSummary :=
  sourceSummary_eq_of_pos_iff fun k => by rw [h]

/-- With one more spend in a source class, the source summary stays the same. Let `0 < c.counts k`,
and let `c'.counts = c.counts.addOne k`. Then `c'.sourceSummary = c.sourceSummary`. -/
theorem sourceSummary_eq_of_counts_eq_addOne {c c' : Candidate} {k : InputClass}
    (hpos : 0 < c.counts k) (hcounts : c'.counts = c.counts.addOne k) :
    c'.sourceSummary = c.sourceSummary := by
  refine sourceSummary_eq_of_pos_iff fun j => ?_
  rw [hcounts]
  by_cases hj : j = k
  · rw [hj, SpendCounts.addOne_self]
    omega
  · rw [SpendCounts.addOne_of_ne hj]

/-- The source summary of the candidate `c` has no transparent source class exactly when `c` is a
candidate of notes: `c.sourceSummary.transparent = false ↔ c.NotesOnly`. -/
theorem transparent_sourceSummary_eq_false_iff (c : Candidate) :
    c.sourceSummary.transparent = false ↔ c.NotesOnly :=
  decide_eq_false_iff_not.trans
    ⟨fun h k hk => Nat.eq_zero_of_not_pos fun hpos => h ⟨k, hpos, hk⟩,
      fun h ⟨k, hpos, hk⟩ => Nat.ne_of_gt hpos (h k hk)⟩

/-- The facts of the source summary of the candidate `c` agree: with a source class with coinbase
outputs or with post-quantum outputs, `c.sourceSummary` has a transparent source class. -/
theorem factsAgree_sourceSummary (c : Candidate) : c.sourceSummary.FactsAgree := by
  have hany : ∀ p : TransparentClass → Bool,
      decide (∃ k, 0 < c.counts k ∧ k.transparent?.any p = true) = true →
        c.sourceSummary.transparent = true := fun p h =>
    have ⟨k, hpos, hk⟩ := of_decide_eq_true h
    decide_eq_true ⟨k, hpos, InputClass.pool?_eq_none_of_any_transparent? hk⟩
  exact fun h => h.elim (hany _) (hany _)

/-- The notes of the value pool `x` are the only source class of the source summary of the candidate
`c` exactly when two facts hold: `0 < c.counts (.notes x)`, and `c.counts k = 0` for every other
input class `k`, which is the notes of another value pool or a transparent input class. -/
theorem onlySource_iff (c : Candidate) (x : Pool) :
    c.sourceSummary.OnlySource x ↔
      0 < c.counts (.notes x) ∧ ∀ k, k ≠ .notes x → c.counts k = 0 := by
  constructor
  · intro h
    refine ⟨(c.sources_eq_true_iff x).mp h.pools_eq_true, InputClass.of_notes_of_pool?_eq_none
      (fun y hy => ?_) fun k hk _ => (transparent_sourceSummary_eq_false_iff c).mp h.2 k hk⟩
    refine Nat.eq_zero_of_not_pos fun hpos => hy ?_
    have hsrc : c.sourceSummary.pools y = true := (c.sources_eq_true_iff y).mpr hpos
    rw [h.1, PoolSet.single_eq_true_iff] at hsrc
    rw [hsrc]
  · intro ⟨hpos, hzero⟩
    refine ⟨funext fun y => ?_, (transparent_sourceSummary_eq_false_iff c).mpr fun k hk =>
      hzero k (InputClass.ne_notes_of_pool?_eq_none hk x)⟩
    rw [Bool.eq_iff_iff, PoolSet.single_eq_true_iff, pools_sourceSummary, sources_eq_true_iff]
    constructor
    · intro hy
      refine Decidable.byContradiction fun hne => Nat.ne_of_gt hy ?_
      exact hzero _ (InputClass.notes_ne_notes hne)
    · intro hy
      rw [hy]
      exact hpos

/-- When the notes of the value pool `x` are the only source class of the candidate `c`, the
transaction has no input from outside `x`: `sumClassesExcept c.counts (.notes x) = 0`. -/
theorem sumClassesExcept_counts_eq_zero_of_onlySource {c : Candidate} {x : Pool}
    (h : c.sourceSummary.OnlySource x) : sumClassesExcept c.counts (.notes x) = 0 :=
  sumClassesExcept_eq_zero ((c.onlySource_iff x).mp h).2

/-- The source summary of a candidate of notes: if `c.NotesOnly` holds, then `c.sourceSummary` is
the source summary of the notes of the source value pools of `c`,
`SourceSummary.ofPools c.sources`. -/
theorem NotesOnly.sourceSummary_eq {c : Candidate} (h : c.NotesOnly) :
    c.sourceSummary = .ofPools c.sources :=
  have hnone : ∀ p : TransparentClass → Bool, ¬ ∃ k, 0 < c.counts k ∧ k.transparent?.any p = true :=
    fun _ ⟨k, hpos, hk⟩ => Nat.ne_of_gt hpos (h k (InputClass.pool?_eq_none_of_any_transparent? hk))
  SourceSummary.ext rfl ((transparent_sourceSummary_eq_false_iff c).mpr h)
    (decide_eq_false (hnone _)) (decide_eq_false (hnone _))

end Candidate

end InputSelection
