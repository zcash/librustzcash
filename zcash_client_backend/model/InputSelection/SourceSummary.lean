import InputSelection.Candidate

/-!
# The source summary of a transaction

This module defines the source summary (`SourceSummary`): the source value pools, whether a source
class holds coinbase outputs, and whether a source class holds post-quantum outputs. A source class
of a candidate is an input class with a positive spend count. A change strategy of this model reads
the source value pools and these two facts about the source classes, and nothing else about them. So
the list of change modes that the change strategy lists is a function of the source summary.

The module defines the source summary of the notes of a set of value pools
(`SourceSummary.ofPools`) and of a candidate (`Candidate.sourceSummary`). It holds these theorems:

* candidates with the same source classes have the same source summary
  (`Candidate.sourceSummary_eq_of_pos_iff`), and so have candidates with the same spend counts
  (`Candidate.sourceSummary_eq_of_counts_eq`) and a candidate with one more spend in a source class
  (`Candidate.sourceSummary_eq_of_counts_eq_addOne`);
* the source summary of a candidate of notes is that of the notes of its source value pools
  (`Candidate.NotesOnly.sourceSummary_eq`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The source summary of a transaction: the source value pools, and two facts about the source
classes. A source class is an input class from which the transaction spends at least one input. A
change strategy of this model reads the source value pools and these two facts about the source
classes, and nothing else about them. -/
@[ext]
structure SourceSummary where
  /-- The source value pools: the value pools whose notes are a source class. -/
  pools : PoolSet
  /-- `true` when some source class holds coinbase outputs (`InputClass.isCoinbase`), and `false`
  otherwise. -/
  coinbase : Bool
  /-- `true` when some source class holds post-quantum outputs (`InputClass.isPostQuantum`), and
  `false` otherwise. -/
  postQuantum : Bool

namespace SourceSummary

/-- The source summary of the notes of a set of value pools. The argument `U` is the set. The result
has the source value pools `U`, no source class with coinbase outputs, and no source class with
post-quantum outputs. -/
def ofPools (U : PoolSet) : SourceSummary :=
  { pools := U, coinbase := false, postQuantum := false }

/-- For a decidable predicate `P` on the source summaries, the statement "`P` holds for every source
summary" is decidable. The instance is the conjunction of `P` over the sets of value pools and the
values of the two Booleans, so `decide` can evaluate it. -/
instance decForall (P : SourceSummary → Prop) [DecidablePred P] : Decidable (∀ src, P src) :=
  decidable_of_iff (∀ (U : PoolSet) (c q : Bool), P ⟨U, c, q⟩)
    ⟨fun h src => h src.pools src.coinbase src.postQuantum, fun h U c q => h ⟨U, c, q⟩⟩

end SourceSummary

/-- The source summary of a candidate. The argument `c` is the candidate. The result has the source
value pools `c.sources`. Its field `coinbase` is `true` exactly when `0 < c.counts k` for some input
class `k` with coinbase outputs, and its field `postQuantum` is `true` exactly when
`0 < c.counts k` for some input class `k` with post-quantum outputs. -/
def Candidate.sourceSummary (c : Candidate) : SourceSummary :=
  { pools := c.sources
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

/-- The source summary of a candidate of notes: if `c.NotesOnly` holds, then `c.sourceSummary` is
the source summary of the notes of the source value pools of `c`,
`SourceSummary.ofPools c.sources`. -/
theorem NotesOnly.sourceSummary_eq {c : Candidate} (h : c.NotesOnly) :
    c.sourceSummary = .ofPools c.sources :=
  have hnone : ∀ p : TransparentClass → Bool, ¬ ∃ k, 0 < c.counts k ∧ k.transparent?.any p = true :=
    fun _ ⟨k, hpos, hk⟩ => Nat.ne_of_gt hpos (h k (InputClass.pool?_eq_none_of_any_transparent? hk))
  SourceSummary.ext rfl (decide_eq_false (hnone _)) (decide_eq_false (hnone _))

end Candidate

end InputSelection
