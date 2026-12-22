import InputSelection.AttemptFacts

/-!
# The potential attempts of a request

This module defines the potential attempts of a request (`PotentialAttempt`,
`SearchContext.potentialAttempts`).

A potential attempt is a kind of attempt with a set of source value pools, without lock classes and
without regard to eligible notes. The wallet knows the potential attempts from the fixed context
alone, before the call to storage.

The module holds these theorems:

* a potential attempt is a pair of the kind `general` with a non-empty set of value pools with
  queries, or of the kind `paymentPool` with the only value pool of the payments, when the payouts
  are payments in one value pool and that value pool has queries
  (`SearchContext.mem_potentialAttempts_iff`);
* every attempt of the list of the attempts has its kind and its source value pools among the
  potential attempts (`SearchContext.toPotential_mem_potentialAttempts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Potential attempts -/

/-- A potential attempt: a kind of attempt (`kind`) with a set of source value pools (`sources`).
A potential attempt has no lock classes, and a source value pool of a potential attempt can have no
eligible note. The wallet knows the potential attempts of a request from the fixed context alone
(`SearchContext.potentialAttempts`). -/
@[ext]
structure PotentialAttempt where
  /-- The kind of the attempt. -/
  kind : AttemptKind
  /-- The source value pools of the attempt. -/
  sources : PoolSet

namespace PotentialAttempt

/-- Equality of potential attempts is decidable. Two potential attempts are equal exactly when they
have the same kind and the same source value pools. The instance is the conjunction of the two
equalities, so `decide` can evaluate it. -/
instance : DecidableEq PotentialAttempt := fun p q =>
  decidable_of_iff (p.kind = q.kind ∧ p.sources = q.sources) PotentialAttempt.ext_iff.symm

end PotentialAttempt

/-- The kind and the source value pools of an attempt, as a potential attempt. The argument `a` is
the attempt. The result has the kind `a.kind` and the source value pools `a.sources`. -/
def Attempt.toPotential (a : Attempt) : PotentialAttempt :=
  { kind := a.kind, sources := a.sources }

namespace SearchContext

variable {sc : SearchContext}

/-- The sets of source value pools of the potential attempts of the kind `general`. The argument
`sc` is the fixed context. The result holds each set `U` of `PoolSet.all` that has a value pool and
whose value pools all have queries, in the order of `PoolSet.all`. -/
def generalSourceSets (sc : SearchContext) : List PoolSet :=
  PoolSet.all.filter fun U => decide ((∃ x, U x = true) ∧ ∀ x, U x = true → sc.queried x = true)

/-- The potential attempts of a request. The argument `sc` is the fixed context. The result holds
first the potential attempt of the kind `paymentPool` with the only source value pool `x`, when
every payout of the request is a payment in `x` (`sc.payouts.onePool? = some x`) and `x` has
queries. It holds then the potential attempt of the kind `general` with each set of
`sc.generalSourceSets`: every non-empty set of value pools with queries. -/
def potentialAttempts (sc : SearchContext) : List PotentialAttempt :=
  ((sc.payouts.onePool?.filter sc.queried).map fun x =>
      ({ kind := .paymentPool, sources := PoolSet.single x } : PotentialAttempt)).toList ++
    sc.generalSourceSets.map fun U => { kind := .general, sources := U }

/-- A set of value pools is in `sc.generalSourceSets` exactly when it has a value pool and all its
value pools have queries. -/
theorem mem_generalSourceSets_iff (sc : SearchContext) (U : PoolSet) :
    U ∈ sc.generalSourceSets ↔ (∃ x, U x = true) ∧ ∀ x, U x = true → sc.queried x = true := by
  rw [generalSourceSets, List.mem_filter, decide_eq_true_iff]
  exact ⟨fun h => h.2, fun h => ⟨PoolSet.mem_all U, h⟩⟩

/-- The potential attempts. A potential attempt `p` is in `sc.potentialAttempts` exactly when one of
two cases holds:

* `p` has the kind `paymentPool` and the only source value pool `x`, every payout of the request is
  a payment in `x`, and `x` has queries;
* `p` has the kind `general`, and its source value pools are a non-empty set of value pools with
  queries. -/
theorem mem_potentialAttempts_iff (sc : SearchContext) (p : PotentialAttempt) :
    p ∈ sc.potentialAttempts ↔
      (p.kind = .paymentPool ∧ ∃ x, sc.payouts.InOnePool x ∧ sc.queried x = true ∧
        p.sources = PoolSet.single x) ∨
      (p.kind = .general ∧ (∃ x, p.sources x = true) ∧
        ∀ x, p.sources x = true → sc.queried x = true) := by
  rw [potentialAttempts, List.mem_append, Option.mem_toList, Option.map_eq_some_iff,
    List.mem_map]
  apply or_congr
  · constructor
    · intro ⟨x, hx, hp⟩
      obtain ⟨hone, hq⟩ := Option.filter_eq_some_iff.mp hx
      rw [← hp]
      exact ⟨rfl, x, (sc.payouts.onePool?_eq_some_iff x).mp hone, hq, rfl⟩
    · intro ⟨hk, x, hpay, hq, hs⟩
      refine ⟨x, Option.filter_eq_some_iff.mpr ⟨(sc.payouts.onePool?_eq_some_iff x).mpr hpay, hq⟩,
        ?_⟩
      exact PotentialAttempt.ext hk.symm hs.symm
  · constructor
    · intro ⟨U, hU, hp⟩
      rw [← hp]
      exact ⟨rfl, (sc.mem_generalSourceSets_iff U).mp hU⟩
    · intro ⟨hk, hne, hq⟩
      exact ⟨p.sources, (sc.mem_generalSourceSets_iff p.sources).mpr ⟨hne, hq⟩,
        PotentialAttempt.ext hk.symm rfl⟩

/-- Every attempt of the list of the attempts has its kind and its source value pools among the
potential attempts: `a.toPotential ∈ sc.potentialAttempts`. -/
theorem toPotential_mem_potentialAttempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : a.toPotential ∈ sc.potentialAttempts := by
  rw [mem_potentialAttempts_iff]
  cases hk : a.kind with
  | paymentPool =>
    obtain ⟨x, hpay, _, hsrc⟩ := sources_eq_single_of_mem_attempts ha hk
    have hx : a.sources x = true := by
      rw [hsrc]
      exact PoolSet.single_self x
    exact Or.inl ⟨hk, x, hpay, sc.queried_of_mem_attempts ha x hx, hsrc⟩
  | general =>
    exact Or.inr ⟨hk, sc.exists_source_of_mem_attempts ha, sc.queried_of_mem_attempts ha⟩

end SearchContext

end InputSelection
