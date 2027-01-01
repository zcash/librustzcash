import InputSelection.RequestChecks

/-!
# The errors of a request and the order of its checks

This module defines the errors of a request (`RequestError`), among them two that are no failed
check: a failed test of the range, and a selection of an all-funds request that is too large. It
also defines the error of the first check of a request that fails, in the order in which the wallet
makes the checks (`SearchContext.checkError?`). The checks are those of the modules `RequestChecks`
and `TransparentChecks`.

The module holds these theorems:

* the result is `none` exactly when the checks pass (`SearchContext.checkError?_eq_none_iff`);
* the result is the error `e` exactly when `e` is the error of a check that fails and every check
  before it passes (`SearchContext.checkError?_eq_some_iff`). For the error of each check there is
  one theorem with its own check and the checks before it
  (`SearchContext.checkError?_eq_paysNothing_iff`,
  `SearchContext.checkError?_eq_closedPoolPayment_iff`,
  `SearchContext.checkError?_eq_paymentPoolNotUsable_iff`,
  `SearchContext.checkError?_eq_requiredBundleNotUsable_iff`,
  `SearchContext.checkError?_eq_payoutBelowRelayDust_iff`,
  `SearchContext.checkError?_eq_onlyCoinbaseSources_iff`,
  `SearchContext.checkError?_eq_ephemeralWithOtherReceiver_iff`,
  `SearchContext.checkError?_eq_noPotentialChangeMode_iff`). Each of the errors of the three checks
  after the first holds the first value pool, in the pool order, that fails the check
  (`SearchContext.firstClosedPoolPayment?`, `SearchContext.firstPaymentNotUsable?`,
  `SearchContext.firstRequiredNotUsable?`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The errors of a request -/

/-- An error of a request: a failed check of the request, a failed test of the range, or a selection
of an all-funds request that is too large. An error of a request is not an error that ends a search
(`SearchError`). -/
inductive RequestError where
  /-- The request pays nothing: it has no payout, and its ZIP 233 amount is 0
  (`Payouts.paysNothing`). An all-funds request never has this error. -/
  | paysNothing
  /-- The value pool `pool` holds a payment, and `pool` is not usable. The value pool `pool` is the
  first such value pool in the pool order. -/
  | paymentPoolNotUsable (pool : Pool)
  /-- The padding of the caller requires the bundle of the value pool `pool`, and `pool` is not
  usable. The value pool `pool` is the first such value pool in the pool order. -/
  | requiredBundleNotUsable (pool : Pool)
  /-- The change strategy lists no change mode for any potential attempt. -/
  | noPotentialChangeMode
  /-- The caller gave a change memo, and no change output that the request can have carries it. The
  change strategy lists no change mode for any potential attempt, and it would list one without the
  change memo (`SearchContext.strategyError`). -/
  | noChangeOutputForMemo
  /-- The value pool `pool` is in the first or the second stage of closure and holds a payment. The
  value pool `pool` is the first such value pool in the pool order. -/
  | closedPoolPayment (pool : Pool)
  /-- A transparent output that the request fixes is worth less than its relay dust threshold. -/
  | payoutBelowRelayDust
  /-- The payouts have a transparent output, or the policy for transparent change is
  `requireTransparentChange`, and coinbase outputs are the only sources that the request names. -/
  | onlyCoinbaseSources
  /-- The request names an ephemeral receiver together with another transparent receiver: a second
  ephemeral receiver, or a receiver that is not ephemeral. -/
  | ephemeralWithOtherReceiver
  /-- The lists fail the test of the range of the request. For a payment, it is the test
  `SearchContext.passesRange` of the lists of the search. For an all-funds request, it is the test
  over all named input classes, and the two functions for such a request return this error too. -/
  | inputsOutOfRange
  /-- The selection of an all-funds request is too large for the work limit `limit` of the wallet.
  The number `work` is more than `limit`, and at most the work of the selection. It is the number of
  the sets of sources when that number alone is more than `limit`, and otherwise the work. The
  wallet returns this error before the selection, so the error does not say whether some choice is
  within the limits. A payment never has this error. -/
  | selectionTooLarge (work limit : Nat)
  deriving DecidableEq, Repr

/-- The error of one check of a request. The argument `p` is the proposition of the check, and `e`
is the error of the check. The result is `none` when `p` holds, and `some e` otherwise. -/
def RequestError.unless (p : Prop) [Decidable p] (e : RequestError) : Option RequestError :=
  if p then none else some e

/-- `RequestError.unless p e` is `none` exactly when `p` holds. -/
theorem RequestError.unless_eq_none_iff {p : Prop} [Decidable p] {e : RequestError} :
    RequestError.unless p e = none ↔ p := by
  unfold RequestError.unless
  split
  next h => exact ⟨fun _ => h, fun _ => rfl⟩
  next h => exact ⟨fun h' => (nomatch h'), fun h' => absurd h' h⟩

/-- `RequestError.unless p e` is `some e'` exactly when `p` does not hold and `e = e'`. -/
theorem RequestError.unless_eq_some_iff {p : Prop} [Decidable p] {e e' : RequestError} :
    RequestError.unless p e = some e' ↔ ¬ p ∧ e = e' := by
  unfold RequestError.unless
  split
  next h => exact ⟨fun h' => (nomatch h'), fun h' => absurd h h'.1⟩
  next h => exact ⟨fun h' => ⟨h, Option.some.inj h'⟩, fun h' => congrArg some h'.2⟩

namespace SearchContext

/-! ## The order of the checks -/

/-- The error of the first check of a request that fails, in the order in which the wallet makes
them. The argument `sc` is the fixed context. The wallet checks first that the request pays
something, then that no value pool in the first or the second stage of closure holds a payment, then
that every value pool that holds a payment is usable, then that every value pool whose bundle the
padding of the caller requires is usable, then that each transparent output that the request fixes
is worth at least its relay dust threshold, then that coinbase outputs are not the only sources of a
request with a transparent output among its payouts or with the policy `requireTransparentChange`,
then that a request that names an ephemeral receiver names no other transparent receiver, and then
that the change strategy lists a change mode for some potential attempt. The result is the error of
the first check that fails: `some .paysNothing`, `some .payoutBelowRelayDust`,
`some .onlyCoinbaseSources`, `some .ephemeralWithOtherReceiver` or `some .noPotentialChangeMode`,
which hold no value pool; or `some (.closedPoolPayment x)`, `some (.paymentPoolNotUsable x)` or
`some (.requiredBundleNotUsable x)`, each for the first value pool `x` that fails that check. The
result is `none` when every check passes. The last check fails for every request without a value
pool (`SearchContext.requestPools`) and without a transparent source class. The checks about
transparent sources come before it, so such a request can also have one of their errors. The model
has no routing and takes the payouts as given. The two checks of the payments in the value pools
pass for the payments that the wallet routed. So the function returns one of their two errors only
for a fixed context that the routing does not produce. -/
def checkError? (sc : SearchContext) : Option RequestError :=
  (RequestError.unless sc.PaysSomething .paysNothing).or <|
  (sc.firstClosedPoolPayment?.map .closedPoolPayment).or <|
  (sc.firstPaymentNotUsable?.map .paymentPoolNotUsable).or <|
  (sc.firstRequiredNotUsable?.map .requiredBundleNotUsable).or <|
  (RequestError.unless sc.PayoutsAboveRelayDust .payoutBelowRelayDust).or <|
  (RequestError.unless sc.NotOnlyCoinbase .onlyCoinbaseSources).or <|
  (RequestError.unless sc.EphemeralAlone .ephemeralWithOtherReceiver).or <|
  RequestError.unless sc.HasPotentialChangeMode .noPotentialChangeMode

/-- No check fails exactly when the checks pass: `sc.checkError? = none` exactly when
`sc.PassesChecks` holds. -/
theorem checkError?_eq_none_iff (sc : SearchContext) : sc.checkError? = none ↔ sc.PassesChecks := by
  simp only [checkError?, Option.or_eq_none_iff, RequestError.unless_eq_none_iff,
    Option.map_eq_none_iff, firstClosedPoolPayment?_eq_none_iff,
    firstPaymentNotUsable?_eq_none_iff, firstRequiredNotUsable?_eq_none_iff, passesChecks_iff]

/-- Every check passes: the result is `none`. -/
theorem checkError?_of_passesChecks {sc : SearchContext} (hc : sc.PassesChecks) :
    sc.checkError? = none :=
  (checkError?_eq_none_iff sc).mpr hc

/-- The error of the first check that fails. The result is `some e` exactly when `e` is the error of
a check that fails and every check before it passes. The statement has one part for each check, in
the order of the checks: either the check fails and `e` is its error, or it passes and the next part
holds. For each of the three checks after the first, `e` holds the first value pool that fails the
check. -/
theorem checkError?_eq_some_iff (sc : SearchContext) (e : RequestError) :
    sc.checkError? = some e ↔
      (¬ sc.PaysSomething ∧ .paysNothing = e) ∨ sc.PaysSomething ∧
      ((∃ x, sc.firstClosedPoolPayment? = some x ∧ .closedPoolPayment x = e) ∨
        sc.NoClosedPoolPayment ∧
      ((∃ x, sc.firstPaymentNotUsable? = some x ∧ .paymentPoolNotUsable x = e) ∨
        sc.PaymentPoolsUsable ∧
      ((∃ x, sc.firstRequiredNotUsable? = some x ∧ .requiredBundleNotUsable x = e) ∨
        sc.RequiredBundlesUsable ∧
      ((¬ sc.PayoutsAboveRelayDust ∧ .payoutBelowRelayDust = e) ∨ sc.PayoutsAboveRelayDust ∧
      ((¬ sc.NotOnlyCoinbase ∧ .onlyCoinbaseSources = e) ∨ sc.NotOnlyCoinbase ∧
      ((¬ sc.EphemeralAlone ∧ .ephemeralWithOtherReceiver = e) ∨ sc.EphemeralAlone ∧
      (¬ sc.HasPotentialChangeMode ∧ .noPotentialChangeMode = e))))))) := by
  simp only [checkError?, Option.or_eq_some_iff, RequestError.unless_eq_none_iff,
    RequestError.unless_eq_some_iff, Option.map_eq_none_iff, Option.map_eq_some_iff,
    firstClosedPoolPayment?_eq_none_iff, firstPaymentNotUsable?_eq_none_iff,
    firstRequiredNotUsable?_eq_none_iff]

/-- The check that the request pays something comes first: its error is the result exactly when the
request pays nothing, whatever the other values of the fixed context are. -/
theorem checkError?_eq_paysNothing_iff (sc : SearchContext) :
    sc.checkError? = some .paysNothing ↔ sc.payouts.paysNothing = true := by
  rw [← not_paysSomething_iff]
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_true, and_false, exists_false, or_false]

/-- The check that no value pool in the first or the second stage of closure holds a payment comes
second: its error, with the value pool `x`, is the result exactly when the request pays something
and `x` is the first value pool that fails that check. -/
theorem checkError?_eq_closedPoolPayment_iff (sc : SearchContext) (x : Pool) :
    sc.checkError? = some (.closedPoolPayment x) ↔
      sc.PaysSomething ∧ sc.firstClosedPoolPayment? = some x := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_false, exists_false, or_false, false_or,
    RequestError.closedPoolPayment.injEq, exists_eq_right]

/-- The check that every value pool that holds a payment is usable comes third: its error, with the
value pool `x`, is the result exactly when the first two checks pass and `x` is the first value pool
that fails the third. -/
theorem checkError?_eq_paymentPoolNotUsable_iff (sc : SearchContext) (x : Pool) :
    sc.checkError? = some (.paymentPoolNotUsable x) ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.firstPaymentNotUsable? = some x := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_false, exists_false, or_false, false_or,
    RequestError.paymentPoolNotUsable.injEq, exists_eq_right]

/-- The check of the required bundles comes fourth: its error, with the value pool `x`, is the
result exactly when the first three checks pass and `x` is the first value pool that fails the
fourth. -/
theorem checkError?_eq_requiredBundleNotUsable_iff (sc : SearchContext) (x : Pool) :
    sc.checkError? = some (.requiredBundleNotUsable x) ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.firstRequiredNotUsable? = some x := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_false, exists_false, or_false, false_or,
    RequestError.requiredBundleNotUsable.injEq, exists_eq_right]

/-- The check of the relay dust threshold comes fifth: its error is the result exactly when the
first four checks pass and the fifth fails. -/
theorem checkError?_eq_payoutBelowRelayDust_iff (sc : SearchContext) :
    sc.checkError? = some .payoutBelowRelayDust ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧
        ¬ sc.PayoutsAboveRelayDust := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_true, and_false, exists_false, or_false,
    false_or]

/-- The check of the coinbase outputs comes sixth: its error is the result exactly when the first
five checks pass and the sixth fails. -/
theorem checkError?_eq_onlyCoinbaseSources_iff (sc : SearchContext) :
    sc.checkError? = some .onlyCoinbaseSources ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧
        sc.PayoutsAboveRelayDust ∧ ¬ sc.NotOnlyCoinbase := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_true, and_false, exists_false, or_false,
    false_or]

/-- The check of the ephemeral receivers comes seventh: its error is the result exactly when the
first six checks pass and the seventh fails. -/
theorem checkError?_eq_ephemeralWithOtherReceiver_iff (sc : SearchContext) :
    sc.checkError? = some .ephemeralWithOtherReceiver ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧
        sc.PayoutsAboveRelayDust ∧ sc.NotOnlyCoinbase ∧ ¬ sc.EphemeralAlone := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_true, and_false, exists_false, or_false,
    false_or]

/-- The check of the change modes comes last: its error is the result exactly when the checks before
it pass and it fails. -/
theorem checkError?_eq_noPotentialChangeMode_iff (sc : SearchContext) :
    sc.checkError? = some .noPotentialChangeMode ↔
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧
        sc.PayoutsAboveRelayDust ∧ sc.NotOnlyCoinbase ∧ sc.EphemeralAlone ∧
        ¬ sc.HasPotentialChangeMode := by
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_true, and_false, exists_false, false_or]

end SearchContext

end InputSelection
