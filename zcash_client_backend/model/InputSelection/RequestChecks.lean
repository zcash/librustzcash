import InputSelection.TransparentChecks

/-!
# The checks of a request

This module defines five of the checks of a request that the wallet makes before the search
(`SearchContext.PaysSomething`, `SearchContext.NoClosedPoolPayment`,
`SearchContext.PaymentPoolsUsable`, `SearchContext.RequiredBundlesUsable`,
`SearchContext.HasPotentialChangeMode`). The module `TransparentChecks` defines the other three
(`SearchContext.PayoutsAboveRelayDust`, `SearchContext.NotOnlyCoinbase`,
`SearchContext.EphemeralAlone`). The proposition that a request passes all eight is
`SearchContext.PassesChecks`. The module `RequestCheckOrder` defines the errors of a request and the
error of the first check that fails.

The wallet makes the eight checks in this order:

* the request pays something (`SearchContext.PaysSomething`): it has a payout, or its ZIP 233 amount
  is more than 0;
* no value pool in the first or the second stage of closure holds a payment;
* every value pool that holds a payment is usable;
* every value pool whose bundle the padding of the caller requires is usable;
* each transparent output that the request fixes is worth at least its relay dust threshold
  (`SearchContext.PayoutsAboveRelayDust`);
* a request with a transparent output among its payouts, or with the policy
  `requireTransparentChange`, does not name coinbase outputs as its only sources
  (`SearchContext.NotOnlyCoinbase`);
* a request that names an ephemeral receiver names no other transparent receiver
  (`SearchContext.EphemeralAlone`);
* the change strategy lists a change mode for some potential attempt.

The first check is for a payment request. An all-funds request fixes one output that receives what
is left, and does not have this check. The wallet makes the first check before the routing: it
routes each payment of a request to a receiver of the address of the payment after that check and
before the others. The wallet routes a payment only to a transparent output, or to a value pool that
is usable and in neither the first nor the second stage of closure. So the two checks of the
payments in the value pools pass for the payments that the wallet routed. When the wallet cannot
route a payment, the request fails with an error of the routing. The model has no routing: a fixed
context holds the payments of each value pool as given. The definitions of the checks apply to every
fixed context, also to one that the routing does not produce, for which these two checks can fail.

The check of the required bundles depends on the padding of a value pool only when a builder takes a
padding argument for the style of its bundle (`BundleStyle.requiresBundle`). A value pool passes the
check without a permission to spend, an eligible note or a cap.

A potential attempt has a source value pool or a transparent source class. So a request whose spend
policy permits transparent sources alone can pass the check of the change modes. A request without a
value pool (`SearchContext.requestPools`) and without a transparent source class fails it
(`SearchContext.not_hasPotentialChangeMode_of_no_source`). The check depends on no cap of a
transparent input class and on no output that the wallet holds.

The model has the first transaction of a ZIP 320 payment alone, with its ephemeral output. The other
checks that concern a ZIP 320 payment have no statement in the model. All transactions that the
wallet creates have the same transaction version. The check that this version is valid at the target
height has no statement in the model either.

For each of the three checks after the first, which are about value pools, the module defines the
first value pool, in the pool order, that fails it (`SearchContext.firstClosedPoolPayment?`,
`SearchContext.firstPaymentNotUsable?`, `SearchContext.firstRequiredNotUsable?`), with the
conditions for each value of the function. The errors of these checks hold that value pool.

The module holds these theorems:

* the change strategy lists a change mode for some potential attempt when the list of the attempts
  is not empty (`SearchContext.hasPotentialChangeMode_of_mem_attempts`), and for none when the
  request has no value pool and no transparent input class is a source class
  (`SearchContext.not_hasPotentialChangeMode_of_no_source`);
* the checks of the closed value pools and of the usable value pools are facts of the guarantees of
  the rule context of each kind of attempt (`SearchContext.noClosedPoolPayment_iff`,
  `SearchContext.paymentPoolsUsable_iff`); under the guarantees of the fixed context the checks pass
  when the list of the attempts is not empty, the request pays something, the value pools of the
  required bundles are usable and the three checks of the module `TransparentChecks` pass
  (`SearchContext.passesChecks_of_mem_attempts`); the guarantees of the rule context of each kind
  follow from the checks and the facts that remain (`SearchContext.ruleGuarantees_of_passesChecks`);
* the checks do not depend on the dust action (`SearchContext.passesChecks_withDustAction`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext}

/-! ## The checks of a request -/

/-- The check that the request pays something. The argument `sc` is the fixed context. The
proposition is that `sc.payouts.paysNothing` is `false`: the request has a payout, or a ZIP 233
amount of more than 0. A payment of the value zero is a payout. The check depends on the payouts
alone. -/
def PaysSomething (sc : SearchContext) : Prop :=
  sc.payouts.paysNothing = false

/-- `PaysSomething` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PaysSomething :=
  inferInstanceAs (Decidable (sc.payouts.paysNothing = false))

/-- The check that the request pays something fails exactly when `sc.payouts.paysNothing` is `true`.
-/
theorem not_paysSomething_iff (sc : SearchContext) :
    ¬ sc.PaysSomething ↔ sc.payouts.paysNothing = true :=
  Iff.of_eq (Bool.not_eq_false _)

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

/-- The first value pool, in the pool order, that is in the first or the second stage of closure and
holds a payment. The argument `sc` is the fixed context. The result is `some x` for the first such
value pool `x` of `Pool.all`, and `none` when there is none. A payment of the value zero counts as a
payment. -/
def firstClosedPoolPayment? (sc : SearchContext) : Option Pool :=
  Pool.firstFailing? fun x => sc.closures x = .firstStage ∨ sc.closures x = .secondStage →
    sc.payouts.paymentCount x = 0

/-- No value pool fails the check of the closed value pools exactly when the check passes. -/
theorem firstClosedPoolPayment?_eq_none_iff (sc : SearchContext) :
    sc.firstClosedPoolPayment? = none ↔ sc.NoClosedPoolPayment :=
  Pool.firstFailing?_eq_none_iff _

/-- The value pool `x` is the first value pool that fails the check of the closed value pools
exactly when `x` is in the first or the second stage of closure, `x` holds a payment, and every
value pool before `x` in the pool order passes the check. -/
theorem firstClosedPoolPayment?_eq_some_iff (sc : SearchContext) (x : Pool) :
    sc.firstClosedPoolPayment? = some x ↔
      ((sc.closures x = .firstStage ∨ sc.closures x = .secondStage) ∧
          0 < sc.payouts.paymentCount x) ∧
        ∀ y, y.index < x.index → sc.closures y = .firstStage ∨ sc.closures y = .secondStage →
          sc.payouts.paymentCount y = 0 := by
  rw [firstClosedPoolPayment?, Pool.firstFailing?_eq_some_iff, Decidable.not_imp_iff_and_not,
    Nat.pos_iff_ne_zero]

/-- The first value pool, in the pool order, that holds a payment and is not usable. The argument
`sc` is the fixed context. The result is `some x` for the first such value pool `x` of `Pool.all`,
and `none` when there is none. A payment of the value zero counts as a payment. -/
def firstPaymentNotUsable? (sc : SearchContext) : Option Pool :=
  Pool.firstFailing? fun x => 0 < sc.payouts.paymentCount x → sc.usable x = true

/-- No value pool fails the check of the usable value pools exactly when the check passes. -/
theorem firstPaymentNotUsable?_eq_none_iff (sc : SearchContext) :
    sc.firstPaymentNotUsable? = none ↔ sc.PaymentPoolsUsable :=
  Pool.firstFailing?_eq_none_iff _

/-- The value pool `x` is the first value pool that fails the check of the usable value pools
exactly when `x` holds a payment, `x` is not usable, and every value pool before `x` in the pool
order passes the check. -/
theorem firstPaymentNotUsable?_eq_some_iff (sc : SearchContext) (x : Pool) :
    sc.firstPaymentNotUsable? = some x ↔
      (0 < sc.payouts.paymentCount x ∧ sc.usable x = false) ∧
        ∀ y, y.index < x.index → 0 < sc.payouts.paymentCount y → sc.usable y = true := by
  rw [firstPaymentNotUsable?, Pool.firstFailing?_eq_some_iff, Decidable.not_imp_iff_and_not,
    Bool.not_eq_true]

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

/-- The first value pool, in the pool order, that fails the check of the required bundles. The
argument `sc` is the fixed context. The result is `some x` for the first value pool `x` of
`Pool.all` whose bundle the padding of the caller requires and that is not usable, and `none` when
there is no such value pool. -/
def firstRequiredNotUsable? (sc : SearchContext) : Option Pool :=
  Pool.firstFailing? fun x =>
    (sc.layout.style x).requiresBundle (sc.layout.padding x) = true → sc.usable x = true

/-- No value pool fails the check of the required bundles exactly when the check passes. -/
theorem firstRequiredNotUsable?_eq_none_iff (sc : SearchContext) :
    sc.firstRequiredNotUsable? = none ↔ sc.RequiredBundlesUsable :=
  Pool.firstFailing?_eq_none_iff _

/-- The value pool `x` is the first value pool that fails the check of the required bundles exactly
when the padding of the caller requires the bundle of `x`, `x` is not usable, and every value pool
before `x` in the pool order passes the check. -/
theorem firstRequiredNotUsable?_eq_some_iff (sc : SearchContext) (x : Pool) :
    sc.firstRequiredNotUsable? = some x ↔
      ((sc.layout.style x).requiresBundle (sc.layout.padding x) = true ∧ sc.usable x = false) ∧
        ∀ y, y.index < x.index →
          (sc.layout.style y).requiresBundle (sc.layout.padding y) = true → sc.usable y = true := by
  rw [firstRequiredNotUsable?, Pool.firstFailing?_eq_some_iff, Decidable.not_imp_iff_and_not,
    Bool.not_eq_true]

/-- The check that the change strategy lists a change mode for some potential attempt. The argument
`sc` is the fixed context. The proposition is that for some potential attempt `p` of
`sc.potentialAttempts`, the list `sc.listedModes p.kind p.sourceSummary` is not empty. -/
def HasPotentialChangeMode (sc : SearchContext) : Prop :=
  ∃ p ∈ sc.potentialAttempts, sc.listedModes p.kind p.sourceSummary ≠ []

/-- `HasPotentialChangeMode` is decidable. -/
instance (sc : SearchContext) : Decidable sc.HasPotentialChangeMode :=
  inferInstanceAs (Decidable
    (∃ p ∈ sc.potentialAttempts, sc.listedModes p.kind p.sourceSummary ≠ []))

/-- The fixed context `sc` passes the eight checks of a request in this model. The structure holds
the eight facts, in the order in which the wallet checks them: the request pays something
(`PaysSomething`); no value pool in the first or the second stage of closure holds a payment
(`NoClosedPoolPayment`); every value pool that holds a payment is usable (`PaymentPoolsUsable`);
every value pool whose bundle the padding of the caller requires is usable
(`RequiredBundlesUsable`); each transparent output that the request fixes is worth at least its
relay dust threshold (`PayoutsAboveRelayDust`); a request with a transparent output among its
payouts, or with the policy `requireTransparentChange`, does not name coinbase outputs as its only
sources (`NotOnlyCoinbase`); a request that names an ephemeral receiver names no other transparent
receiver (`EphemeralAlone`); and the change strategy lists a change mode for some potential attempt
(`HasPotentialChangeMode`). -/
structure PassesChecks (sc : SearchContext) : Prop where
  /-- The request has a payout, or a ZIP 233 amount of more than 0. -/
  paysSomething : sc.PaysSomething
  /-- No value pool in the first or the second stage of closure holds a payment. -/
  noClosedPoolPayment : sc.NoClosedPoolPayment
  /-- Every value pool that holds a payment is usable. -/
  paymentPoolsUsable : sc.PaymentPoolsUsable
  /-- Every value pool whose bundle the padding of the caller requires is usable. -/
  requiredBundlesUsable : sc.RequiredBundlesUsable
  /-- Each transparent output that the request fixes is worth at least its relay dust threshold. -/
  payoutsAboveRelayDust : sc.PayoutsAboveRelayDust
  /-- A request with a transparent output among its payouts, or with the policy
  `requireTransparentChange`, does not name coinbase outputs as its only sources. -/
  notOnlyCoinbase : sc.NotOnlyCoinbase
  /-- A request that names an ephemeral receiver names no other transparent receiver. -/
  ephemeralAlone : sc.EphemeralAlone
  /-- The change strategy lists a change mode for some potential attempt. -/
  hasPotentialChangeMode : sc.HasPotentialChangeMode

/-- `sc.PassesChecks` holds exactly when each of its eight facts holds. -/
theorem passesChecks_iff (sc : SearchContext) :
    sc.PassesChecks ↔
      (sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧ sc.PayoutsAboveRelayDust ∧ sc.NotOnlyCoinbase ∧
        sc.EphemeralAlone ∧ sc.HasPotentialChangeMode) :=
  ⟨fun h => ⟨h.paysSomething, h.noClosedPoolPayment, h.paymentPoolsUsable, h.requiredBundlesUsable,
      h.payoutsAboveRelayDust, h.notOnlyCoinbase, h.ephemeralAlone, h.hasPotentialChangeMode⟩,
    fun ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ => ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩⟩

/-- `PassesChecks` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PassesChecks :=
  decidable_of_iff _ (passesChecks_iff sc).symm

/-- The checks of a request do not depend on the dust action: the fixed context
`sc.withDustAction action` passes them exactly when `sc` passes them. The two fixed contexts differ
only in the settings of rule V1, and no check concerns these settings. -/
theorem passesChecks_withDustAction (sc : SearchContext) (action : DustAction) :
    (sc.withDustAction action).PassesChecks ↔ sc.PassesChecks := by
  rw [passesChecks_iff, passesChecks_iff]
  exact Iff.rfl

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
change mode for the potential attempt `sc.toPotential a`. -/
theorem hasPotentialChangeMode_of_mem_attempts {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.HasPotentialChangeMode := by
  refine ⟨sc.toPotential a, toPotential_mem_potentialAttempts ha, ?_⟩
  rw [sourceSummary_toPotential (isSourceClass_of_mem_attempts ha)]
  exact changeModes_ne_nil_of_mem_attempts ha

/-- A request without a source has no potential attempt. If the request has no value pool
(`SearchContext.requestPools`), and no transparent input class is a source class, then the change
strategy lists a change mode for no potential attempt: `sc.HasPotentialChangeMode` does not
hold. -/
theorem not_hasPotentialChangeMode_of_no_source (hpool : ∀ x, sc.requestPools x = false)
    (hclass : ∀ t, sc.isSourceClass t = false) : ¬ sc.HasPotentialChangeMode := by
  intro ⟨p, hp, _⟩
  have hq : ∀ x, sc.queried x ≠ true := fun x hx =>
    Bool.eq_false_iff.mp (hpool x) ((sc.queried_eq_true_iff x).mp hx).2.1
  rcases (sc.mem_potentialAttempts_iff p).mp hp with
    ⟨_, ⟨x, _, hx, _⟩, _⟩ | ⟨_, ⟨x, hx⟩ | hne, hall, hsub⟩
  · exact hq x hx
  · exact hq x (hall x hx)
  · obtain ⟨t, ht⟩ := List.exists_mem_of_ne_nil _ hne
    exact Bool.eq_false_iff.mp (hclass t) ((sc.mem_sourceClassList_iff t).mp (hsub.subset ht))

/-- Under the guarantees of the fixed context, the checks of a request pass when the list of the
attempts of a search is not empty, the request pays something, every value pool whose bundle the
padding of the caller requires is usable, and the three checks about transparent outputs and
transparent sources pass. These five checks do not follow from the guarantees or from the attempts.
-/
theorem passesChecks_of_mem_attempts (hg : sc.Guarantees) (hpays : sc.PaysSomething)
    (hreq : sc.RequiredBundlesUsable) (hdust : sc.PayoutsAboveRelayDust)
    (hcoinbase : sc.NotOnlyCoinbase) (hephemeral : sc.EphemeralAlone)
    {lists : SearchLists} {a : Attempt}
    (ha : a ∈ sc.attempts lists) : sc.PassesChecks where
  paysSomething := hpays
  paymentPoolsUsable := (hg.rules .general).paymentsUsable
  hasPotentialChangeMode := hasPotentialChangeMode_of_mem_attempts ha
  noClosedPoolPayment := (hg.rules .general).noClosedPoolPayment
  requiredBundlesUsable := hreq
  payoutsAboveRelayDust := hdust
  notOnlyCoinbase := hcoinbase
  ephemeralAlone := hephemeral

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

end InputSelection
