import InputSelection.AttemptFacts
import InputSelection.ListSublists

/-!
# The potential attempts of a request

This module defines the potential attempts of a request (`PotentialAttempt`,
`SearchContext.potentialAttempts`).

A potential attempt is a kind of attempt with a set of source value pools and a list of transparent
input classes, without lock classes and without regard to eligible notes and outputs. The value
pools and the classes are not both empty. The wallet knows the potential attempts from the fixed
context alone, before the call to storage.

The module holds these theorems:

* a potential attempt has the kind `general`, value pools with queries and source classes, not both
  empty; or it has the kind `paymentPool`, the only value pool of the payments and no transparent
  input class, when the payouts are payments in one value pool and that value pool has queries
  (`SearchContext.mem_potentialAttempts_iff`);
* for a request without a source class, the potential attempts have no transparent input class
  (`SearchContext.potentialAttempts_of_no_sources`);
* every attempt of the list of the attempts has its kind, its source value pools and the classes of
  its outputs among the potential attempts (`SearchContext.toPotential_mem_potentialAttempts`), with
  the source summary of the attempt (`SearchContext.sourceSummary_toPotential`);
* the facts of the source summary of a potential attempt agree
  (`PotentialAttempt.factsAgree_sourceSummary`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

open ListSublists (sublists mem_sublists_iff)

/-! ## Potential attempts -/

/-- A potential attempt: a kind of attempt (`kind`) with a set of source value pools (`sources`) and
a list of transparent input classes (`classes`). A potential attempt has no lock classes. A source
value pool of a potential attempt can have no eligible note, and a class of it can have no eligible
output. The wallet knows the potential attempts of a request from the fixed context alone
(`SearchContext.potentialAttempts`). -/
@[ext]
structure PotentialAttempt where
  /-- The kind of the attempt. -/
  kind : AttemptKind
  /-- The source value pools of the attempt. -/
  sources : PoolSet
  /-- The transparent input classes of the attempt. The default is the empty list: a transaction of
  the attempt spends no transparent output. -/
  classes : List TransparentClass := []

namespace PotentialAttempt

/-- Equality of potential attempts is decidable. Two potential attempts are equal exactly when they
have the same kind, the same source value pools and the same transparent input classes. The instance
is the conjunction of the three equalities, so `decide` can evaluate it. -/
instance : DecidableEq PotentialAttempt := fun p q =>
  decidable_of_iff (p.kind = q.kind ∧ p.sources = q.sources ∧ p.classes = q.classes)
    PotentialAttempt.ext_iff.symm

/-- The source summary of a potential attempt. The argument `p` is the potential attempt. The result
has the source value pools of `p`. Its field `transparent` is `true` exactly when `p.classes` is not
empty. Its field `coinbase` is `true` exactly when some class of `p.classes` holds coinbase outputs,
and its field `postQuantum` is `true` exactly when some class of `p.classes` holds post-quantum
outputs. -/
def sourceSummary (p : PotentialAttempt) : SourceSummary :=
  { pools := p.sources
    transparent := !p.classes.isEmpty
    coinbase := p.classes.any fun t => (InputClass.transparent t).isCoinbase
    postQuantum := p.classes.any fun t => (InputClass.transparent t).isPostQuantum }

/-- The facts of the source summary of the potential attempt `p` agree: with a class of coinbase
outputs or a post-quantum class among `p.classes`, `p.sourceSummary` has a transparent source class.
-/
theorem factsAgree_sourceSummary (p : PotentialAttempt) : p.sourceSummary.FactsAgree :=
  SourceSummary.factsAgree_of_any _ _ _ _

end PotentialAttempt

namespace SearchContext

variable {sc : SearchContext}

/-- The potential attempt of an attempt. The argument `sc` is the fixed context, and `a` is the
attempt. The result has the kind and the source value pools of `a`, and the source classes `t` for
which some output of `a.outputs` has the class `t`. -/
def toPotential (sc : SearchContext) (a : Attempt) : PotentialAttempt :=
  { kind := a.kind
    sources := a.sources
    classes := sc.sourceClassList.filter fun t => a.outputs.any fun o => decide (o.cls = t) }

/-- The sources of the potential attempts of the kind `general`. The argument `sc` is the fixed
context. The result holds each pair of a set of value pools with queries, in the order of
`PoolSet.all`, and a list of source classes from `sc.sourceClassList`, without the pair that has
neither a value pool nor a class. -/
def generalSourceSets (sc : SearchContext) : List (PoolSet × List TransparentClass) :=
  ((PoolSet.all.filter fun U => decide (∀ x, U x = true → sc.queried x = true)).flatMap fun U =>
    (sublists sc.sourceClassList).map (Prod.mk U)).filter
      fun p => decide ((∃ x, p.1 x = true) ∨ p.2 ≠ [])

/-- The potential attempts of a request. The argument `sc` is the fixed context. The result holds
first the potential attempt of the kind `paymentPool` with the only source value pool `x` and no
transparent input class, when every payout of the request is a payment in `x`
(`sc.payouts.onePool? = some x`) and `x` has queries. It holds then the potential attempt of the
kind `general` with each pair of `sc.generalSourceSets`: value pools with queries and source
classes, not both empty. -/
def potentialAttempts (sc : SearchContext) : List PotentialAttempt :=
  ((sc.payouts.onePool?.filter sc.queried).map fun x =>
      ({ kind := .paymentPool, sources := PoolSet.single x } : PotentialAttempt)).toList ++
    sc.generalSourceSets.map fun p => { kind := .general, sources := p.1, classes := p.2 }

/-- A pair of a set of value pools and a list of classes is in `sc.generalSourceSets` exactly when
the two are not both empty, all its value pools have queries, and its classes are some of
`sc.sourceClassList` in their order. -/
theorem mem_generalSourceSets_iff (sc : SearchContext) (p : PoolSet × List TransparentClass) :
    p ∈ sc.generalSourceSets ↔ ((∃ x, p.1 x = true) ∨ p.2 ≠ []) ∧
      (∀ x, p.1 x = true → sc.queried x = true) ∧ p.2.Sublist sc.sourceClassList := by
  rw [generalSourceSets, List.mem_filter, decide_eq_true_iff, List.mem_flatMap, and_comm]
  refine and_congr_right fun _ => ?_
  constructor
  · intro ⟨U, hU, hp⟩
    obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hp
    exact ⟨of_decide_eq_true (List.mem_filter.mp hU).2, mem_sublists_iff.mp hs⟩
  · intro ⟨hq, hs⟩
    exact ⟨p.1, List.mem_filter.mpr ⟨PoolSet.mem_all _, decide_eq_true hq⟩,
      List.mem_map.mpr ⟨p.2, mem_sublists_iff.mpr hs, rfl⟩⟩

/-- The potential attempts. A potential attempt `p` is in `sc.potentialAttempts` exactly when one of
two cases holds:

* `p` has the kind `paymentPool`, the only source value pool `x` and no transparent input class,
  every payout of the request is a payment in `x`, and `x` has queries;
* `p` has the kind `general`, it has a source value pool or a transparent input class, each of its
  source value pools has queries, and its classes are some of `sc.sourceClassList` in their
  order. -/
theorem mem_potentialAttempts_iff (sc : SearchContext) (p : PotentialAttempt) :
    p ∈ sc.potentialAttempts ↔
      (p.kind = .paymentPool ∧ (∃ x, sc.payouts.InOnePool x ∧ sc.queried x = true ∧
        p.sources = PoolSet.single x) ∧ p.classes = []) ∨
      (p.kind = .general ∧ ((∃ x, p.sources x = true) ∨ p.classes ≠ []) ∧
        (∀ x, p.sources x = true → sc.queried x = true) ∧
          p.classes.Sublist sc.sourceClassList) := by
  rw [potentialAttempts, List.mem_append, Option.mem_toList, Option.map_eq_some_iff,
    List.mem_map]
  apply or_congr
  · constructor
    · intro ⟨x, hx, hp⟩
      obtain ⟨hone, hq⟩ := Option.filter_eq_some_iff.mp hx
      rw [← hp]
      exact ⟨rfl, ⟨x, (sc.payouts.onePool?_eq_some_iff x).mp hone, hq, rfl⟩, rfl⟩
    · intro ⟨hk, ⟨x, hpay, hq, hs⟩, hc⟩
      exact ⟨x, Option.filter_eq_some_iff.mpr ⟨(sc.payouts.onePool?_eq_some_iff x).mpr hpay, hq⟩,
        PotentialAttempt.ext hk.symm hs.symm hc.symm⟩
  · constructor
    · intro ⟨q, hq, hp⟩
      rw [← hp]
      exact ⟨rfl, (sc.mem_generalSourceSets_iff q).mp hq⟩
    · intro ⟨hk, h⟩
      exact ⟨(p.sources, p.classes), (sc.mem_generalSourceSets_iff _).mpr h,
        PotentialAttempt.ext hk.symm rfl rfl⟩

/-- The potential attempts of a request without a source class. They are the potential attempt in
the value pool of the payments, when there is one, and the potential attempt of the kind `general`
with each non-empty set of value pools with queries. None has a transparent input class. -/
theorem potentialAttempts_of_no_sources (h : ∀ t, sc.isSourceClass t = false) :
    sc.potentialAttempts =
      ((sc.payouts.onePool?.filter sc.queried).map fun x =>
        ({ kind := .paymentPool, sources := PoolSet.single x } : PotentialAttempt)).toList ++
      (PoolSet.all.filter fun U =>
        decide ((∃ x, U x = true) ∧ ∀ x, U x = true → sc.queried x = true)).map fun U =>
          { kind := .general, sources := U } := by
  have hsource : sc.sourceClassList = [] :=
    List.filter_eq_nil_iff.mpr fun t _ => Bool.eq_false_iff.mp (h t)
  have hflat : ∀ l : List PoolSet, (l.flatMap fun U =>
      (sublists ([] : List TransparentClass)).map (Prod.mk U)) = l.map fun U => (U, []) := by
    intro l
    induction l with
    | nil => rfl
    | cons U rest ih =>
      rw [List.flatMap_cons, ih]
      rfl
  have hsets : sc.generalSourceSets = (PoolSet.all.filter fun U =>
      decide ((∃ x, U x = true) ∧ ∀ x, U x = true → sc.queried x = true)).map
        fun U => (U, []) := by
    unfold generalSourceSets
    rw [hsource, hflat, List.filter_map, List.filter_filter]
    refine congrArg (List.map _) (List.filter_congr fun U _ => ?_)
    rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_iff, decide_eq_true_iff]
    show decide ((∃ x, U x = true) ∨ ([] : List TransparentClass) ≠ []) = true ∧ _ ↔ _
    rw [decide_eq_true_iff]
    exact and_congr_left fun _ => ⟨fun h => h.resolve_right fun hn => hn rfl, Or.inl⟩
  rw [potentialAttempts, hsets, List.map_map]
  rfl

/-- Each output of an attempt of the list has a source class. -/
theorem isSourceClass_of_mem_attempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : ∀ o ∈ a.outputs, sc.isSourceClass o.cls = true :=
  fun _ ho => ((isOutputSet_of_mem_attempts ha).of_mem ho).1

/-- A transparent input class is a class of the potential attempt `sc.toPotential a` exactly when it
is a source class and some output of `a.outputs` has it. -/
theorem mem_classes_toPotential_iff (sc : SearchContext) (a : Attempt) (t : TransparentClass) :
    t ∈ (sc.toPotential a).classes ↔ sc.isSourceClass t = true ∧ ∃ o ∈ a.outputs, o.cls = t := by
  show t ∈ sc.sourceClassList.filter _ ↔ _
  rw [List.mem_filter, sc.mem_sourceClassList_iff, List.any_eq_true]
  exact and_congr_right fun _ => exists_congr fun o => and_congr_right fun _ => decide_eq_true_iff

/-- The source summary of the potential attempt of an attempt is that of the attempt, when each
output of the attempt has a source class. -/
theorem sourceSummary_toPotential {a : Attempt}
    (h : ∀ o ∈ a.outputs, sc.isSourceClass o.cls = true) :
    (sc.toPotential a).sourceSummary = a.sourceSummary := by
  have hany : ∀ p : TransparentClass → Bool,
      (sc.toPotential a).classes.any p = a.outputs.any fun o => p o.cls := by
    intro p
    rw [Bool.eq_iff_iff, List.any_eq_true, List.any_eq_true]
    constructor
    · intro ⟨t, ht, hp⟩
      obtain ⟨_, o, ho, rfl⟩ := (sc.mem_classes_toPotential_iff a t).mp ht
      exact ⟨o, ho, hp⟩
    · intro ⟨o, ho, hp⟩
      exact ⟨o.cls, (sc.mem_classes_toPotential_iff a _).mpr ⟨h o ho, o, ho, rfl⟩, hp⟩
  have htransparent : (!(sc.toPotential a).classes.isEmpty) = !a.outputs.isEmpty := by
    rw [Bool.eq_iff_iff, Bool.not_eq_true', Bool.not_eq_true',
      List.isEmpty_eq_false_iff_exists_mem, List.isEmpty_eq_false_iff_exists_mem]
    constructor
    · intro ⟨t, ht⟩
      obtain ⟨_, o, ho, _⟩ := (sc.mem_classes_toPotential_iff a t).mp ht
      exact ⟨o, ho⟩
    · intro ⟨o, ho⟩
      exact ⟨o.cls, (sc.mem_classes_toPotential_iff a _).mpr ⟨h o ho, o, ho, rfl⟩⟩
  show SourceSummary.mk _ _ _ _ = SourceSummary.mk _ _ _ _
  rw [SourceSummary.mk.injEq]
  exact ⟨rfl, htransparent, hany _, hany _⟩

/-- Every attempt of the list of the attempts has its kind, its source value pools and the classes
of its outputs among the potential attempts: `sc.toPotential a ∈ sc.potentialAttempts`. -/
theorem toPotential_mem_potentialAttempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.toPotential a ∈ sc.potentialAttempts := by
  rw [mem_potentialAttempts_iff]
  cases hk : a.kind with
  | paymentPool =>
    obtain ⟨x, hpay, _, hsrc, houtputs⟩ := sources_eq_single_of_mem_attempts ha hk
    have hx : a.sources x = true := by
      rw [hsrc]
      exact PoolSet.single_self x
    refine Or.inl ⟨hk, ⟨x, hpay, sc.queried_of_mem_attempts ha x hx, hsrc⟩, ?_⟩
    refine List.eq_nil_iff_forall_not_mem.mpr fun t ht => ?_
    obtain ⟨_, o, ho, _⟩ := (sc.mem_classes_toPotential_iff a t).mp ht
    rw [houtputs] at ho
    exact absurd ho List.not_mem_nil
  | general =>
    refine Or.inr ⟨hk, ?_, sc.queried_of_mem_attempts ha, List.filter_sublist⟩
    refine (exists_source_or_outputs_ne_nil_of_mem_attempts ha).imp_right fun hne => ?_
    obtain ⟨o, ho⟩ := List.exists_mem_of_ne_nil _ hne
    exact List.ne_nil_of_mem ((sc.mem_classes_toPotential_iff a o.cls).mpr
      ⟨isSourceClass_of_mem_attempts ha o ho, o, ho, rfl⟩)

end SearchContext

end InputSelection
