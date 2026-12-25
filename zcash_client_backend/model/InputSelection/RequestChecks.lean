import InputSelection.PotentialAttempts

/-!
# The checks of a request

This module defines the checks of a request that the wallet makes before the search
(`SearchContext.NoClosedPoolPayment`, `SearchContext.PaymentPoolsUsable`,
`SearchContext.RequiredBundlesUsable`, `SearchContext.HasPotentialChangeMode`, together
`SearchContext.PassesChecks`), the errors of a request (`RequestError`), and the error of the first
check that fails, in the order in which the wallet checks them (`SearchContext.checkError?`).

The model has no ZIP 320 payment and no transaction version. So four of the checks of a request
have a statement in the model. The wallet checks them in this order: no value pool in the first or
the second stage of closure holds a payment; every value pool that holds a payment is usable; every
value pool whose bundle the padding of the caller requires is usable; and the change strategy lists
a change mode for some potential attempt. The checks apply to the payouts after the wallet routes
each payment to a value pool. The check of the required bundles depends on the padding of a value
pool only when a builder takes a padding argument for the style of its bundle
(`BundleStyle.requiresBundle`). A value pool passes the check without a permission to spend, an
eligible note or a cap. The checks that concern a ZIP 320 payment have no statement in the model.
All transactions that the wallet creates have the same transaction version. The check that this
version is valid at the target height has no statement in the model either.

The module holds these theorems:

* the change strategy lists a change mode for some potential attempt when the list of the
  attempts is not empty (`SearchContext.hasPotentialChangeMode_of_mem_attempts`);
* the checks of the closed value pools and of the usable value pools are facts of the
  guarantees of the rule context of each kind of attempt (`SearchContext.noClosedPoolPayment_iff`,
  `SearchContext.paymentPoolsUsable_iff`); under the guarantees of the fixed context the checks pass
  when the list of the attempts is not empty and the value pools of the required bundles are usable
  (`SearchContext.passesChecks_of_mem_attempts`); the guarantees of the rule context of each kind
  follow from the checks and the facts that remain (`SearchContext.ruleGuarantees_of_passesChecks`);
* the error of the first failed check: `none` exactly when the checks pass
  (`SearchContext.checkError?_eq_none_iff`), and each error exactly when its check fails and the
  checks before it pass (`SearchContext.checkError?_eq_closedPoolPayment_iff`,
  `SearchContext.checkError?_eq_paymentPoolNotUsable_iff`,
  `SearchContext.checkError?_eq_requiredBundleNotUsable_iff`,
  `SearchContext.checkError?_eq_noPotentialChangeMode_iff`); the error of the required bundles holds
  the first value pool, in the pool order, that fails the check
  (`SearchContext.firstRequiredNotUsable?`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext}

/-! ## The checks of a request -/

/-- The check that no value pool in the first or the second stage of closure holds a payment, also
none of the value zero. The argument `sc` is the fixed context. The proposition is the fact
`NoClosedPoolPayment` of the rule context of the kind `general`: for every value pool `x`, if
`sc.closures x = .firstStage` or `sc.closures x = .secondStage`, then
`sc.payouts.paymentCount x = 0`. The fact depends only on the closure states and the payouts. The
rule contexts of both kinds have the same closure states and payouts
(`SearchContext.noClosedPoolPayment_iff`). -/
def NoClosedPoolPayment (sc : SearchContext) : Prop :=
  (sc.ruleContext .general).NoClosedPoolPayment

/-- `NoClosedPoolPayment` is decidable. -/
instance (sc : SearchContext) : Decidable sc.NoClosedPoolPayment :=
  inferInstanceAs (Decidable (sc.ruleContext .general).NoClosedPoolPayment)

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

/-- The check that every value pool whose bundle the padding of the caller requires is usable. The
argument `sc` is the fixed context. The proposition is that for every value pool `x`, if
`(sc.layout.style x).requiresBundle (sc.layout.padding x) = true`, then `sc.usable x = true`. A
builder takes no padding argument for a bundle with separate spends and outputs, so the padding of a
value pool with that style of bundle never fails the check. -/
def RequiredBundlesUsable (sc : SearchContext) : Prop :=
  ∀ x, (sc.layout.style x).requiresBundle (sc.layout.padding x) = true → sc.usable x = true

/-- `RequiredBundlesUsable` is decidable. -/
instance (sc : SearchContext) : Decidable sc.RequiredBundlesUsable :=
  inferInstanceAs (Decidable (∀ x,
    (sc.layout.style x).requiresBundle (sc.layout.padding x) = true → sc.usable x = true))

/-- The check of the required bundles does not depend on the dust action: the fixed context
`sc.withDustAction action` passes it exactly when `sc` passes it. The two fixed contexts have the
same layout context and the same usable value pools. -/
theorem requiredBundlesUsable_withDustAction (sc : SearchContext) (action : DustAction) :
    (sc.withDustAction action).RequiredBundlesUsable ↔ sc.RequiredBundlesUsable :=
  Iff.rfl

/-- Whether the value pool `x` fails the check of the required bundles. The argument `sc` is the
fixed context, and `x` is the value pool. The result is `true` exactly when the padding of the
caller requires the bundle of `x` and `x` is not usable. -/
def requiredNotUsable (sc : SearchContext) (x : Pool) : Bool :=
  (sc.layout.style x).requiresBundle (sc.layout.padding x) && !sc.usable x

/-- The value pool `x` does not fail the check of the required bundles exactly when `x` is usable
whenever the padding of the caller requires its bundle. -/
theorem requiredNotUsable_eq_false_iff (sc : SearchContext) (x : Pool) :
    sc.requiredNotUsable x = false ↔
      ((sc.layout.style x).requiresBundle (sc.layout.padding x) = true → sc.usable x = true) := by
  unfold requiredNotUsable
  generalize (sc.layout.style x).requiresBundle (sc.layout.padding x) = req
  generalize sc.usable x = u
  cases req <;> cases u <;> decide

/-- The first value pool, in the pool order, that fails the check of the required bundles. The
argument `sc` is the fixed context. The result is `some x` for the first value pool `x` of
`Pool.all` with `sc.requiredNotUsable x = true`, and `none` when no value pool fails the
check. -/
def firstRequiredNotUsable? (sc : SearchContext) : Option Pool :=
  Pool.first? sc.requiredNotUsable

/-- No value pool fails the check of the required bundles exactly when the check passes. -/
theorem firstRequiredNotUsable?_eq_none_iff (sc : SearchContext) :
    sc.firstRequiredNotUsable? = none ↔ sc.RequiredBundlesUsable := by
  rw [firstRequiredNotUsable?, Pool.first?_eq_none_iff]
  exact forall_congr' fun x => sc.requiredNotUsable_eq_false_iff x

/-- The value pool `x` is the first value pool that fails the check of the required bundles
exactly when the padding of the caller requires the bundle of `x`, `x` is not usable, and every
value pool before `x` in the pool order passes the check. -/
theorem firstRequiredNotUsable?_eq_some_iff (sc : SearchContext) (x : Pool) :
    sc.firstRequiredNotUsable? = some x ↔
      sc.requiredNotUsable x = true ∧
        ∀ y, y.index < x.index →
          ((sc.layout.style y).requiresBundle (sc.layout.padding y) = true →
            sc.usable y = true) := by
  rw [firstRequiredNotUsable?, Pool.first?_eq_some_iff]
  exact and_congr Iff.rfl
    (forall_congr' fun y => imp_congr Iff.rfl (sc.requiredNotUsable_eq_false_iff y))

/-- The check that the change strategy lists a change mode for some potential attempt. The argument
`sc` is the fixed context. The proposition is that for some potential attempt `p` of
`sc.potentialAttempts`, the list `sc.changeModes p.kind p.sources` is not empty. -/
def HasPotentialChangeMode (sc : SearchContext) : Prop :=
  ∃ p ∈ sc.potentialAttempts, sc.changeModes p.kind p.sources ≠ []

/-- `HasPotentialChangeMode` is decidable. -/
instance (sc : SearchContext) : Decidable sc.HasPotentialChangeMode :=
  inferInstanceAs (Decidable (∃ p ∈ sc.potentialAttempts, sc.changeModes p.kind p.sources ≠ []))

/-- The fixed context `sc` passes the four checks of a request in this model. The structure holds
the four facts: every value pool that holds a payment is usable; the change strategy lists a change
mode for some potential attempt; no value pool in the first or the second stage of closure holds a
payment; and every value pool whose bundle the padding of the caller requires is usable.
The model has no ZIP 320 payment and no transaction version, and no fact of the structure concerns
them. -/
structure PassesChecks (sc : SearchContext) : Prop where
  /-- Every value pool that holds a payment is usable. -/
  paymentPoolsUsable : sc.PaymentPoolsUsable
  /-- The change strategy lists a change mode for some potential attempt. -/
  hasPotentialChangeMode : sc.HasPotentialChangeMode
  /-- No value pool in the first or the second stage of closure holds a payment. -/
  noClosedPoolPayment : sc.NoClosedPoolPayment
  /-- Every value pool whose bundle the padding of the caller requires is usable. -/
  requiredBundlesUsable : sc.RequiredBundlesUsable

/-- `sc.PassesChecks` holds exactly when each of its four facts holds. -/
theorem passesChecks_iff (sc : SearchContext) :
    sc.PassesChecks ↔
      (sc.PaymentPoolsUsable ∧ sc.HasPotentialChangeMode ∧ sc.NoClosedPoolPayment ∧
        sc.RequiredBundlesUsable) :=
  ⟨fun h => ⟨h.paymentPoolsUsable, h.hasPotentialChangeMode, h.noClosedPoolPayment,
      h.requiredBundlesUsable⟩,
    fun ⟨h1, h2, h3, h4⟩ => ⟨h1, h2, h3, h4⟩⟩

/-- `PassesChecks` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PassesChecks :=
  decidable_of_iff _ (passesChecks_iff sc).symm

/-! ## The checks and the guarantees -/

/-- The kind of the rule context does not matter for the check that every value pool that holds a
payment is usable: it is the fact `PaymentsUsable` of the rule context of each kind of attempt. -/
theorem paymentPoolsUsable_iff (sc : SearchContext) (k : AttemptKind) :
    sc.PaymentPoolsUsable ↔ (sc.ruleContext k).PaymentsUsable :=
  Iff.rfl

/-- The kind of the rule context does not matter for the check that no value pool in the first or
the second stage of closure holds a payment: it is the fact `NoClosedPoolPayment` of the rule
context of each kind of attempt. -/
theorem noClosedPoolPayment_iff (sc : SearchContext) (k : AttemptKind) :
    sc.NoClosedPoolPayment ↔ (sc.ruleContext k).NoClosedPoolPayment :=
  Iff.rfl

/-- The change strategy lists a change mode for some potential attempt when the list of the
attempts of a search is not empty: for an attempt `a` of the list, the change strategy lists a
change mode for the potential attempt `a.toPotential`. -/
theorem hasPotentialChangeMode_of_mem_attempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.HasPotentialChangeMode :=
  ⟨a.toPotential, toPotential_mem_potentialAttempts ha, changeModes_ne_nil_of_mem_attempts ha⟩

/-- Under the guarantees of the fixed context, the checks of a request pass when the list of the
attempts of a search is not empty and every value pool whose bundle the padding of the caller
requires is usable. The last check does not follow from the guarantees or from the attempts. -/
theorem passesChecks_of_mem_attempts (hg : sc.Guarantees) (hreq : sc.RequiredBundlesUsable)
    {lists : SearchLists} {a : Attempt} (ha : a ∈ sc.attempts lists) : sc.PassesChecks where
  paymentPoolsUsable := (hg.rules .general).paymentsUsable
  hasPotentialChangeMode := hasPotentialChangeMode_of_mem_attempts ha
  noClosedPoolPayment := (hg.rules .general).noClosedPoolPayment
  requiredBundlesUsable := hreq

/-- The guarantees of the rule context of the kind `k` follow from the checks of a request and the
facts that the checks do not establish. Let the checks pass. Let no usable value pool be in the
state "not active", and let the account be able to receive change only in a usable value pool that
is not in the second stage of closure. Let the change of each change mode that the change strategy
lists for the kind `k` go only to a value pool in which the account can receive change, and to a
value pool in the first stage of closure only if that value pool is a source value pool. Then the
rule context of the kind `k` has the guarantees. The first two facts are about the usable value
pools and the value pools in which the account can receive change, which the wallet computes. The
last two are about the change strategy. -/
theorem ruleGuarantees_of_passesChecks (hc : sc.PassesChecks) {k : AttemptKind}
    (hactive : (sc.ruleContext k).UsableActive) (hrecv : (sc.ruleContext k).ReceiveChangeUsable)
    (hlisted : (sc.ruleContext k).ListedCanReceiveChange)
    (hfirst : (sc.ruleContext k).ListedFirstStageSource) : (sc.ruleContext k).Guarantees where
  usableActive := hactive
  paymentsUsable := hc.paymentPoolsUsable
  noClosedPoolPayment := hc.noClosedPoolPayment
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
  /-- The padding of the caller requires the bundle of the value pool `pool`, and `pool` is not
  usable. The value pool `pool` is the first such value pool in the pool order. -/
  | requiredBundleNotUsable (pool : Pool)
  /-- The change strategy lists no change mode for any potential attempt. -/
  | noPotentialChangeMode
  /-- A value pool in the first or the second stage of closure holds a payment. -/
  | closedPoolPayment
  /-- The note lists fail the test of the range (`SearchLists.passesRange`). -/
  | inputsOutOfRange
  deriving DecidableEq, Repr

namespace SearchContext

variable {sc : SearchContext}

/-! ## The order of the checks -/

/-- The error of the first check of a request that fails, in the order in which the wallet checks
them. The argument `sc` is the fixed context. The wallet checks first that no value pool in the
first or the second stage of closure holds a payment, then that every value pool that holds a
payment is usable, then that every value pool whose bundle the padding of the caller requires is
usable, and then that the change strategy lists a change mode for some potential attempt. The result
is the error of the first check that fails: `some .closedPoolPayment`, `some .paymentPoolNotUsable`,
`some (.requiredBundleNotUsable x)` for the first value pool `x` that fails the third check, or
`some .noPotentialChangeMode`; and `none` when every check passes. -/
def checkError? (sc : SearchContext) : Option RequestError :=
  if ¬ sc.NoClosedPoolPayment then some .closedPoolPayment
  else if ¬ sc.PaymentPoolsUsable then some .paymentPoolNotUsable
  else
    match sc.firstRequiredNotUsable? with
    | some x => some (.requiredBundleNotUsable x)
    | none => if ¬ sc.HasPotentialChangeMode then some .noPotentialChangeMode else none

/-- A value pool in the first or the second stage of closure holds a payment: the result is
`some .closedPoolPayment`. -/
theorem checkError?_of_not_noClosedPoolPayment (h : ¬ sc.NoClosedPoolPayment) :
    sc.checkError? = some .closedPoolPayment := by
  rw [checkError?, ite_eq_left h]

/-- The first check passes, and a value pool that holds a payment is not usable: the result is
`some .paymentPoolNotUsable`. -/
theorem checkError?_of_not_paymentPoolsUsable (h1 : sc.NoClosedPoolPayment)
    (h : ¬ sc.PaymentPoolsUsable) : sc.checkError? = some .paymentPoolNotUsable := by
  rw [checkError?, ite_eq_right (fun hn => hn h1), ite_eq_left h]

/-- The first two checks pass: the result depends only on the check of the required bundles and on
the check of the change modes. If `x` is the first value pool that fails the check of the required
bundles, the result is `some (.requiredBundleNotUsable x)`. If no value pool fails it, the result is
`some .noPotentialChangeMode` when the change strategy lists no change mode for any potential
attempt, and `none` otherwise. -/
theorem checkError?_of_paymentPoolsUsable (h1 : sc.NoClosedPoolPayment)
    (h2 : sc.PaymentPoolsUsable) :
    sc.checkError? =
      match sc.firstRequiredNotUsable? with
      | some x => some (.requiredBundleNotUsable x)
      | none => if ¬ sc.HasPotentialChangeMode then some .noPotentialChangeMode else none := by
  rw [checkError?, ite_eq_right (fun hn => hn h1), ite_eq_right (fun hn => hn h2)]

/-- The first two checks pass, and `x` is the first value pool whose bundle the padding of the
caller requires and that is not usable: the result is `some (.requiredBundleNotUsable x)`. -/
theorem checkError?_of_firstRequiredNotUsable?_eq_some (h1 : sc.NoClosedPoolPayment)
    (h2 : sc.PaymentPoolsUsable) {x : Pool} (h : sc.firstRequiredNotUsable? = some x) :
    sc.checkError? = some (.requiredBundleNotUsable x) := by
  rw [checkError?_of_paymentPoolsUsable h1 h2, h]

/-- The first three checks pass, and the change strategy lists no change mode for any potential
attempt: the result is `some .noPotentialChangeMode`. -/
theorem checkError?_of_not_hasPotentialChangeMode (h1 : sc.NoClosedPoolPayment)
    (h2 : sc.PaymentPoolsUsable) (h3 : sc.RequiredBundlesUsable)
    (h : ¬ sc.HasPotentialChangeMode) : sc.checkError? = some .noPotentialChangeMode := by
  rw [checkError?_of_paymentPoolsUsable h1 h2, (sc.firstRequiredNotUsable?_eq_none_iff).mpr h3]
  exact ite_eq_left h

/-- Every check passes: the result is `none`. -/
theorem checkError?_of_passesChecks (hc : sc.PassesChecks) : sc.checkError? = none := by
  rw [checkError?_of_paymentPoolsUsable hc.noClosedPoolPayment hc.paymentPoolsUsable,
    (sc.firstRequiredNotUsable?_eq_none_iff).mpr hc.requiredBundlesUsable]
  exact ite_eq_right (fun hn => hn hc.hasPotentialChangeMode)

/-- The first two checks pass: the result is one of three values, each with the facts of its
case. It is `none` when the check of the required bundles and the check of the change modes pass.
It is `some .noPotentialChangeMode` when the check of the required bundles passes and the check of
the change modes fails. It is `some (.requiredBundleNotUsable x)` when `x` is the first value pool
that fails the check of the required bundles. -/
theorem checkError?_cases_of_paymentPoolsUsable (h1 : sc.NoClosedPoolPayment)
    (h2 : sc.PaymentPoolsUsable) :
    (sc.checkError? = none ∧ sc.RequiredBundlesUsable ∧ sc.HasPotentialChangeMode) ∨
      (sc.checkError? = some .noPotentialChangeMode ∧ sc.RequiredBundlesUsable ∧
        ¬ sc.HasPotentialChangeMode) ∨
      ∃ x, sc.checkError? = some (.requiredBundleNotUsable x) ∧
        sc.firstRequiredNotUsable? = some x := by
  cases hf : sc.firstRequiredNotUsable? with
  | some x =>
    exact Or.inr (Or.inr ⟨x, checkError?_of_firstRequiredNotUsable?_eq_some h1 h2 hf, rfl⟩)
  | none =>
    have h3 := (sc.firstRequiredNotUsable?_eq_none_iff).mp hf
    by_cases hH : sc.HasPotentialChangeMode
    · exact Or.inl ⟨checkError?_of_passesChecks ⟨h2, hH, h1, h3⟩, h3, hH⟩
    · exact Or.inr (Or.inl ⟨checkError?_of_not_hasPotentialChangeMode h1 h2 h3 hH, h3, hH⟩)

/-- No check fails exactly when the checks pass: `sc.checkError? = none` exactly when
`sc.PassesChecks` holds. -/
theorem checkError?_eq_none_iff (sc : SearchContext) : sc.checkError? = none ↔ sc.PassesChecks := by
  refine ⟨fun h => ?_, checkError?_of_passesChecks⟩
  by_cases hN : sc.NoClosedPoolPayment
  · by_cases hP : sc.PaymentPoolsUsable
    · rcases checkError?_cases_of_paymentPoolsUsable hN hP with
        ⟨_, hR, hH⟩ | ⟨he, _, _⟩ | ⟨x, he, _⟩
      · exact ⟨hP, hH, hN, hR⟩
      · rw [he] at h
        nomatch h
      · rw [he] at h
        nomatch h
    · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
      nomatch h
  · rw [checkError?_of_not_noClosedPoolPayment hN] at h
    nomatch h

/-- The check that no value pool in the first or the second stage of closure holds a payment comes
first: its error is the result exactly when that check fails. -/
theorem checkError?_eq_closedPoolPayment_iff (sc : SearchContext) :
    sc.checkError? = some .closedPoolPayment ↔ ¬ sc.NoClosedPoolPayment := by
  refine ⟨fun h hN => ?_, checkError?_of_not_noClosedPoolPayment⟩
  by_cases hP : sc.PaymentPoolsUsable
  · rcases checkError?_cases_of_paymentPoolsUsable hN hP with ⟨he, _⟩ | ⟨he, _⟩ | ⟨x, he, _⟩ <;>
      rw [he] at h <;> nomatch h
  · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
    nomatch h

/-- The check that every value pool that holds a payment is usable comes second: its error is the
result exactly when the first check passes and the second fails. -/
theorem checkError?_eq_paymentPoolNotUsable_iff (sc : SearchContext) :
    sc.checkError? = some .paymentPoolNotUsable ↔
      sc.NoClosedPoolPayment ∧ ¬ sc.PaymentPoolsUsable := by
  refine ⟨fun h => ?_, fun ⟨hN, hP⟩ => checkError?_of_not_paymentPoolsUsable hN hP⟩
  by_cases hN : sc.NoClosedPoolPayment
  · refine ⟨hN, fun hP => ?_⟩
    rcases checkError?_cases_of_paymentPoolsUsable hN hP with ⟨he, _⟩ | ⟨he, _⟩ | ⟨x, he, _⟩ <;>
      rw [he] at h <;> nomatch h
  · rw [checkError?_of_not_noClosedPoolPayment hN] at h
    nomatch h

/-- The check of the required bundles comes third: its error, with the value pool `x`, is the
result exactly when the first two checks pass and `x` is the first value pool that fails the
third. -/
theorem checkError?_eq_requiredBundleNotUsable_iff (sc : SearchContext) (x : Pool) :
    sc.checkError? = some (.requiredBundleNotUsable x) ↔
      sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧ sc.firstRequiredNotUsable? = some x := by
  refine ⟨fun h => ?_, fun ⟨hN, hP, hx⟩ => checkError?_of_firstRequiredNotUsable?_eq_some hN hP hx⟩
  by_cases hN : sc.NoClosedPoolPayment
  · by_cases hP : sc.PaymentPoolsUsable
    · rcases checkError?_cases_of_paymentPoolsUsable hN hP with
        ⟨he, _⟩ | ⟨he, _⟩ | ⟨y, he, hy⟩
      · rw [he] at h
        nomatch h
      · rw [he] at h
        nomatch h
      · rw [he, Option.some.injEq, RequestError.requiredBundleNotUsable.injEq] at h
        rw [← h]
        exact ⟨hN, hP, hy⟩
    · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
      nomatch h
  · rw [checkError?_of_not_noClosedPoolPayment hN] at h
    nomatch h

/-- The check of the change modes comes last: its error is the result exactly when the first three
checks pass and the fourth fails. -/
theorem checkError?_eq_noPotentialChangeMode_iff (sc : SearchContext) :
    sc.checkError? = some .noPotentialChangeMode ↔
      sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧ sc.RequiredBundlesUsable ∧
        ¬ sc.HasPotentialChangeMode := by
  refine ⟨fun h => ?_,
    fun ⟨hN, hP, hR, hH⟩ => checkError?_of_not_hasPotentialChangeMode hN hP hR hH⟩
  by_cases hN : sc.NoClosedPoolPayment
  · by_cases hP : sc.PaymentPoolsUsable
    · rcases checkError?_cases_of_paymentPoolsUsable hN hP with
        ⟨he, _⟩ | ⟨_, hR, hH⟩ | ⟨x, he, _⟩
      · rw [he] at h
        nomatch h
      · exact ⟨hN, hP, hR, hH⟩
      · rw [he] at h
        nomatch h
    · rw [checkError?_of_not_paymentPoolsUsable hN hP] at h
      nomatch h
  · rw [checkError?_of_not_noClosedPoolPayment hN] at h
    nomatch h

end SearchContext

end InputSelection
