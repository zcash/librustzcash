import InputSelection.AttemptFacts

/-!
# The checks of a request and the potential attempts

This module defines the potential attempts of a request (`PotentialAttempt`,
`SearchContext.potentialAttempts`), the checks of a request that the wallet makes before the search
(`SearchContext.NoSecondStagePayment`, `SearchContext.PaymentPoolsUsable`,
`SearchContext.HasPotentialChangeMode`, together `SearchContext.PassesChecks`), the errors of a
request (`RequestError`), and the error of the first check that fails, in the order in which the
wallet checks them (`SearchContext.checkError?`).

A potential attempt is a kind of attempt with a set of source value pools, without lock classes and
without regard to eligible notes. The wallet knows the potential attempts from the fixed context
alone, before the call to storage.

The model has no ZIP 320 payment and no transaction version. So three of the checks of a request
have a statement in the model. The wallet checks them in this order: no value pool in the second
stage of closure holds a payment; every value pool that holds a payment is usable; and the change
strategy lists a change mode for some potential attempt. The checks apply to the payouts after the
wallet routes each payment to a value pool. The checks that concern a ZIP 320 payment and the
transaction version of a ZIP 233 amount have no statement in the model.

The module holds these theorems:

* a potential attempt is a pair of the kind `general` with a non-empty set of value pools with
  queries, or of the kind `paymentPool` with the only value pool of the payments, when the payouts
  are payments in one value pool and that value pool has queries
  (`SearchContext.mem_potentialAttempts_iff`);
* every attempt of the list of the attempts has its kind and its source value pools among the
  potential attempts (`SearchContext.toPotential_mem_potentialAttempts`); so the change strategy
  lists a change mode for some potential attempt when the list is not empty
  (`SearchContext.hasPotentialChangeMode_of_mem_attempts`);
* the checks of the second stage of closure and of the usable value pools are facts of the
  guarantees of the rule context of each kind of attempt (`SearchContext.noSecondStagePayment_iff`,
  `SearchContext.paymentPoolsUsable_iff`); under the guarantees of the fixed context the checks pass
  when the list of the attempts is not empty (`SearchContext.passesChecks_of_mem_attempts`); the
  guarantees of the rule context of each kind follow from the checks and the facts that remain
  (`SearchContext.ruleGuarantees_of_passesChecks`);
* the error of the first failed check: `none` exactly when the checks pass
  (`SearchContext.checkError?_eq_none_iff`), and each error exactly when its check fails and the
  checks before it pass (`SearchContext.checkError?_eq_secondStagePayment_iff`,
  `SearchContext.checkError?_eq_paymentPoolNotUsable_iff`,
  `SearchContext.checkError?_eq_noPotentialChangeMode_iff`).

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

/-! ## The checks of a request -/

/-- The check that no value pool in the second stage of closure holds a payment, also none of the
value zero. The argument `sc` is the fixed context. The proposition is the fact
`NoSecondStagePayment` of the rule context of the kind `general`: for every value pool `x`, if
`sc.closures x = .secondStage`, then `sc.payouts.paymentCount x = 0`. The fact depends only on the
closure states and the payouts. The rule contexts of both kinds have the same closure states and
payouts (`SearchContext.noSecondStagePayment_iff`). -/
def NoSecondStagePayment (sc : SearchContext) : Prop :=
  (sc.ruleContext .general).NoSecondStagePayment

/-- `NoSecondStagePayment` is decidable. -/
instance (sc : SearchContext) : Decidable sc.NoSecondStagePayment :=
  inferInstanceAs (Decidable (sc.ruleContext .general).NoSecondStagePayment)

/-- The check that every value pool that holds a payment is usable. The argument `sc` is the fixed
context. The proposition is the fact `PaymentsUsable` of the rule context of the kind `general`:
for every value pool `x`, if `0 < sc.payouts.paymentCount x`, then `sc.usable x = true`. A payment
of the value zero counts as a payment. The fact depends only on the payouts and the usable value
pools. The rule contexts of both kinds have the same payouts and usable value pools
(`SearchContext.paymentPoolsUsable_iff`). -/
def PaymentPoolsUsable (sc : SearchContext) : Prop :=
  (sc.ruleContext .general).PaymentsUsable

/-- `PaymentPoolsUsable` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PaymentPoolsUsable :=
  inferInstanceAs (Decidable (sc.ruleContext .general).PaymentsUsable)

/-- The check that the change strategy lists a change mode for some potential attempt. The argument
`sc` is the fixed context. The proposition is that for some potential attempt `p` of
`sc.potentialAttempts`, the list `sc.changeModes p.kind p.sources` is not empty. -/
def HasPotentialChangeMode (sc : SearchContext) : Prop :=
  ∃ p ∈ sc.potentialAttempts, sc.changeModes p.kind p.sources ≠ []

/-- `HasPotentialChangeMode` is decidable. -/
instance (sc : SearchContext) : Decidable sc.HasPotentialChangeMode :=
  inferInstanceAs (Decidable (∃ p ∈ sc.potentialAttempts, sc.changeModes p.kind p.sources ≠ []))

/-- The fixed context `sc` passes the three checks of a request in this model. The structure holds
the three facts: every value pool that holds a payment is usable; the change strategy lists a change
mode for some potential attempt; and no value pool in the second stage of closure holds a payment.
The model has no ZIP 320 payment and no transaction version, and no fact of the structure concerns
them. -/
structure PassesChecks (sc : SearchContext) : Prop where
  /-- Every value pool that holds a payment is usable. -/
  paymentPoolsUsable : sc.PaymentPoolsUsable
  /-- The change strategy lists a change mode for some potential attempt. -/
  hasPotentialChangeMode : sc.HasPotentialChangeMode
  /-- No value pool in the second stage of closure holds a payment. -/
  noSecondStagePayment : sc.NoSecondStagePayment

/-- `sc.PassesChecks` holds exactly when each of its three facts holds. -/
theorem passesChecks_iff (sc : SearchContext) :
    sc.PassesChecks ↔
      (sc.PaymentPoolsUsable ∧ sc.HasPotentialChangeMode ∧ sc.NoSecondStagePayment) :=
  ⟨fun h => ⟨h.paymentPoolsUsable, h.hasPotentialChangeMode, h.noSecondStagePayment⟩,
    fun ⟨h1, h2, h3⟩ => ⟨h1, h2, h3⟩⟩

/-- `PassesChecks` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PassesChecks :=
  decidable_of_iff _ (passesChecks_iff sc).symm

/-! ## The checks and the guarantees -/

/-- The kind of the rule context does not matter for the check that every value pool that holds a
payment is usable: it is the fact `PaymentsUsable` of the rule context of each kind of attempt. -/
theorem paymentPoolsUsable_iff (sc : SearchContext) (k : AttemptKind) :
    sc.PaymentPoolsUsable ↔ (sc.ruleContext k).PaymentsUsable :=
  Iff.rfl

/-- The kind of the rule context does not matter for the check that no value pool in the second
stage of closure holds a payment: it is the fact `NoSecondStagePayment` of the rule context of each
kind of attempt. -/
theorem noSecondStagePayment_iff (sc : SearchContext) (k : AttemptKind) :
    sc.NoSecondStagePayment ↔ (sc.ruleContext k).NoSecondStagePayment :=
  Iff.rfl

/-- The change strategy lists a change mode for some potential attempt when the list of the
attempts of a search is not empty: for an attempt `a` of the list, the change strategy lists a
change mode for the potential attempt `a.toPotential`. -/
theorem hasPotentialChangeMode_of_mem_attempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.HasPotentialChangeMode :=
  ⟨a.toPotential, toPotential_mem_potentialAttempts ha, changeModes_ne_nil_of_mem_attempts ha⟩

/-- Under the guarantees of the fixed context, the checks of a request pass when the list of the
attempts of a search is not empty. -/
theorem passesChecks_of_mem_attempts (hg : sc.Guarantees) {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.PassesChecks where
  paymentPoolsUsable := (hg.rules .general).paymentsUsable
  hasPotentialChangeMode := hasPotentialChangeMode_of_mem_attempts ha
  noSecondStagePayment := (hg.rules .general).noSecondStagePayment

/-- The guarantees of the rule context of the kind `k` follow from the checks of a request and the
facts that the checks do not establish. Let the checks pass. Let no usable value pool be in the
state "not active", and let the account be able to receive change only in a usable value pool that
is not in the second stage of closure. Let every change mode that the change strategy lists for the
kind `k` have its change in a value pool in which the account can receive change, and in a value
pool in the first stage of closure only if that value pool is a source value pool. Then the rule
context of the kind `k` has the guarantees. The first two facts are about the usable value pools
and the value pools in which the account can receive change, which the wallet computes. The last
two are about the change strategy. -/
theorem ruleGuarantees_of_passesChecks (hc : sc.PassesChecks) {k : AttemptKind}
    (hactive : (sc.ruleContext k).UsableActive) (hrecv : (sc.ruleContext k).ReceiveChangeUsable)
    (hlisted : (sc.ruleContext k).ListedCanReceiveChange)
    (hfirst : (sc.ruleContext k).ListedFirstStageSource) : (sc.ruleContext k).Guarantees where
  usableActive := hactive
  paymentsUsable := hc.paymentPoolsUsable
  noSecondStagePayment := hc.noSecondStagePayment
  receiveChangeUsable := hrecv
  listedCanReceiveChange := hlisted
  listedFirstStageSource := hfirst

end SearchContext

/-! ## The errors of a request -/

/-- An error of a request: a failed check of the request, or a failed test of the range. An error
of a request is not an error that ends a search (`SearchError`). -/
inductive RequestError where
  /-- A value pool that holds a payment is not usable. -/
  | paymentPoolNotUsable
  /-- The change strategy lists no change mode for any potential attempt. -/
  | noPotentialChangeMode
  /-- A value pool in the second stage of closure holds a payment. -/
  | secondStagePayment
  /-- The note lists fail the test of the range (`SearchLists.passesRange`). -/
  | inputsOutOfRange
  deriving DecidableEq, Repr

namespace SearchContext

variable {sc : SearchContext}

/-! ## The order of the checks -/

/-- The error of the first check of a request that fails, in the order in which the wallet checks
them. The argument `sc` is the fixed context. The wallet checks first that no value pool in the
second stage of closure holds a payment, then that every value pool that holds a payment is usable,
and then that the change strategy lists a change mode for some potential attempt. The result is the
error of the first check that fails: `some .secondStagePayment`, `some .paymentPoolNotUsable` or
`some .noPotentialChangeMode`; and `none` when every check passes. -/
def checkError? (sc : SearchContext) : Option RequestError :=
  if ¬ sc.NoSecondStagePayment then some .secondStagePayment
  else if ¬ sc.PaymentPoolsUsable then some .paymentPoolNotUsable
  else if ¬ sc.HasPotentialChangeMode then some .noPotentialChangeMode else none

/-- A value pool in the second stage of closure holds a payment: the result is
`some .secondStagePayment`. -/
theorem checkError?_of_not_noSecondStagePayment (h : ¬ sc.NoSecondStagePayment) :
    sc.checkError? = some .secondStagePayment := by
  rw [checkError?, ite_eq_left h]

/-- The first check passes, and a value pool that holds a payment is not usable: the result is
`some .paymentPoolNotUsable`. -/
theorem checkError?_of_not_paymentPoolsUsable (h1 : sc.NoSecondStagePayment)
    (h : ¬ sc.PaymentPoolsUsable) : sc.checkError? = some .paymentPoolNotUsable := by
  rw [checkError?, ite_eq_right (fun hn => hn h1), ite_eq_left h]

/-- The first two checks pass, and the change strategy lists no change mode for any potential
attempt: the result is `some .noPotentialChangeMode`. -/
theorem checkError?_of_not_hasPotentialChangeMode (h1 : sc.NoSecondStagePayment)
    (h2 : sc.PaymentPoolsUsable) (h : ¬ sc.HasPotentialChangeMode) :
    sc.checkError? = some .noPotentialChangeMode := by
  rw [checkError?, ite_eq_right (fun hn => hn h1), ite_eq_right (fun hn => hn h2), ite_eq_left h]

/-- Every check passes: the result is `none`. -/
theorem checkError?_of_passesChecks (hc : sc.PassesChecks) : sc.checkError? = none := by
  rw [checkError?, ite_eq_right (fun hn => hn hc.noSecondStagePayment),
    ite_eq_right (fun hn => hn hc.paymentPoolsUsable),
    ite_eq_right (fun hn => hn hc.hasPotentialChangeMode)]

/-- No check fails exactly when the checks pass: `sc.checkError? = none` exactly when
`sc.PassesChecks` holds. -/
theorem checkError?_eq_none_iff (sc : SearchContext) : sc.checkError? = none ↔ sc.PassesChecks := by
  refine ⟨fun h => ?_, checkError?_of_passesChecks⟩
  by_cases h1 : sc.NoSecondStagePayment
  · by_cases h2 : sc.PaymentPoolsUsable
    · by_cases h3 : sc.HasPotentialChangeMode
      · exact ⟨h2, h3, h1⟩
      · rw [checkError?_of_not_hasPotentialChangeMode h1 h2 h3] at h
        nomatch h
    · rw [checkError?_of_not_paymentPoolsUsable h1 h2] at h
      nomatch h
  · rw [checkError?_of_not_noSecondStagePayment h1] at h
    nomatch h

/-- The check that no value pool in the second stage of closure holds a payment comes first: its
error is the result exactly when that check fails. -/
theorem checkError?_eq_secondStagePayment_iff (sc : SearchContext) :
    sc.checkError? = some .secondStagePayment ↔ ¬ sc.NoSecondStagePayment := by
  refine ⟨fun h hN => ?_, checkError?_of_not_noSecondStagePayment⟩
  by_cases hP : sc.PaymentPoolsUsable
  · by_cases hH : sc.HasPotentialChangeMode
    · rw [checkError?_of_passesChecks ⟨hP, hH, hN⟩] at h
      nomatch h
    · rw [checkError?_of_not_hasPotentialChangeMode hN hP hH] at h
      nomatch h
  · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
    nomatch h

/-- The check that every value pool that holds a payment is usable comes second: its error is the
result exactly when the first check passes and the second fails. -/
theorem checkError?_eq_paymentPoolNotUsable_iff (sc : SearchContext) :
    sc.checkError? = some .paymentPoolNotUsable ↔
      sc.NoSecondStagePayment ∧ ¬ sc.PaymentPoolsUsable := by
  refine ⟨fun h => ?_, fun ⟨hN, hP⟩ => checkError?_of_not_paymentPoolsUsable hN hP⟩
  by_cases hN : sc.NoSecondStagePayment
  · refine ⟨hN, fun hP => ?_⟩
    by_cases hH : sc.HasPotentialChangeMode
    · rw [checkError?_of_passesChecks ⟨hP, hH, hN⟩] at h
      nomatch h
    · rw [checkError?_of_not_hasPotentialChangeMode hN hP hH] at h
      nomatch h
  · rw [checkError?_of_not_noSecondStagePayment hN] at h
    nomatch h

/-- The check of the change modes comes last: its error is the result exactly when the first two
checks pass and the third fails. -/
theorem checkError?_eq_noPotentialChangeMode_iff (sc : SearchContext) :
    sc.checkError? = some .noPotentialChangeMode ↔
      sc.NoSecondStagePayment ∧ sc.PaymentPoolsUsable ∧ ¬ sc.HasPotentialChangeMode := by
  refine ⟨fun h => ?_, fun ⟨hN, hP, hH⟩ => checkError?_of_not_hasPotentialChangeMode hN hP hH⟩
  by_cases hN : sc.NoSecondStagePayment
  · by_cases hP : sc.PaymentPoolsUsable
    · refine ⟨hN, hP, fun hH => ?_⟩
      rw [checkError?_of_passesChecks ⟨hP, hH, hN⟩] at h
      nomatch h
    · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
      nomatch h
  · rw [checkError?_of_not_noSecondStagePayment hN] at h
    nomatch h

end SearchContext

end InputSelection
