import InputSelection.Request
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the checks about transparent outputs and transparent sources

The checks of a request about the relay dust threshold, coinbase outputs and ephemeral receivers,
with their errors, and the order of the checks after the first, which is the check that the request
pays something:

* the boundary of the relay dust threshold for a P2PKH output, for a post-quantum output and for the
  ephemeral output of a ZIP 320 payment, for every dust action;
* a request with a transparent payment whose spend policy permits coinbase outputs, alone and with
  other sources; the transparent source classes of a request;
* the value pools of a request that names no ephemeral receiver; a request that names ephemeral
  receivers, alone and with other receivers, with and without a permitted value pool; and the errors
  of a request that names one ephemeral receiver, with coinbase outputs as its only permitted
  transparent sources and without a permitted transparent input class;
* a request in which given checks fail (`failing`): the checks that fail when each error is the
  first, and the two checks of each adjacent pair among the seven checks after the first.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.TransparentCheckCases

open InputSelection
open InputSelection.Examples.Fixtures (nu8Layout allPools ironwoodPayment requestSearch)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase pqChange twoTransparentPayments classSources)
open InputSelection.Examples.ChangeStrategyFixtures (noPools)
open InputSelection.Examples.RequestFixtures (oneIronwood)

/-! ## The relay dust threshold -/

/-- The fixed context `requestSearch` with one transparent payment worth `value` with an output of
`size` bytes, and no other payout. -/
def paymentOf (value size : Nat) : SearchContext :=
  { requestSearch with
    payouts := { twoTransparentPayments with transparentPayments := [⟨value, size⟩] } }

/-- The boundary for a P2PKH output of 34 bytes, for every dust action: a payment of 53 fails the
check, and a payment of 54 passes it. A payment of the value zero fails it. -/
example (action : DustAction) :
    ((paymentOf 53 p2pkhOutputSize).withDustAction action).checkError? =
        some .payoutBelowRelayDust ∧
      ((paymentOf 54 p2pkhOutputSize).withDustAction action).checkError? = none ∧
      ((paymentOf 0 p2pkhOutputSize).withDustAction action).checkError? =
        some .payoutBelowRelayDust := by
  cases action <;> decide

/-- The boundary for a post-quantum output of 42 bytes, for every dust action: a payment of 56 fails
the check, and a payment of 57 passes it. The payment of 56 is above the threshold of a P2PKH
output. -/
example (action : DustAction) :
    pqChange.size = 42 ∧
      ((paymentOf 56 pqChange.size).withDustAction action).checkError? =
        some .payoutBelowRelayDust ∧
      ((paymentOf 57 pqChange.size).withDustAction action).checkError? = none ∧
      ((paymentOf 56 p2pkhOutputSize).withDustAction action).checkError? = none := by
  cases action <;> decide

/-- The ephemeral output of a ZIP 320 payment is a payout with the size of a P2PKH output. Worth 53,
it fails the check, and worth 54, it passes, for every dust action. -/
example (action : DustAction) :
    let withEphemeral := fun value => { requestSearch.withDustAction action with
      payouts := { ironwoodPayment with ephemeralOutput := some value } }
    (withEphemeral 53).checkError? = some .payoutBelowRelayDust ∧
      (withEphemeral 54).checkError? = none := by
  cases action <;> decide

/-- One of two transparent payments below its threshold fails the check, by
`SearchContext.not_payoutsAboveRelayDust_iff` and
`SearchContext.checkError?_eq_payoutBelowRelayDust_iff`. -/
example :
    { requestSearch with payouts := { twoTransparentPayments with
      transparentPayments := [⟨25_000, p2pkhOutputSize⟩, ⟨53, p2pkhOutputSize⟩] } }.checkError? =
      some .payoutBelowRelayDust :=
  (SearchContext.checkError?_eq_payoutBelowRelayDust_iff _).mpr
    ⟨by decide, by decide, by decide, by decide,
      (SearchContext.not_payoutsAboveRelayDust_iff _).mpr
        ⟨⟨53, p2pkhOutputSize⟩, by decide, by decide⟩⟩

/-! ## Coinbase outputs as the only sources -/

/-- The fixed context `requestSearch` with the payouts `payouts`, the permitted value pools `pools`
and the transparent sources `sources`. -/
def sourcesSearch (payouts : Payouts) (pools : PoolSet) (sources : TransparentSources) :
    SearchContext :=
  { requestSearch with payouts := payouts, permitted := pools, transparentSources := sources }

/-- A request with two transparent payments whose only permitted sources are P2PKH coinbase outputs
fails the check. With an ephemeral output in the place of the transparent payments, it fails too. -/
example :
    (sourcesSearch twoTransparentPayments noPools (classSources [p2pkhCoinbase])).checkError? =
        some .onlyCoinbaseSources ∧
      (sourcesSearch { ironwoodPayment with ephemeralOutput := some 10_000 } noPools
        (classSources [p2pkhCoinbase])).checkError? = some .onlyCoinbaseSources := by
  decide

/-- The four ways to pass the check: a value pool of the request, although it is not usable; a
permitted class without coinbase outputs; no permitted transparent input class; and no transparent
output among the payouts. -/
example :
    ({ sourcesSearch twoTransparentPayments (.single .sapling) (classSources [p2pkhCoinbase]) with
        usable := noPools }).NotOnlyCoinbase ∧
      (sourcesSearch twoTransparentPayments noPools
        (classSources [p2pkhCoinbase, p2pkh])).NotOnlyCoinbase ∧
      (sourcesSearch twoTransparentPayments noPools .none).NotOnlyCoinbase ∧
      (sourcesSearch ironwoodPayment noPools (classSources [p2pkhCoinbase])).NotOnlyCoinbase := by
  decide

/-- A spend policy that permits no transparent input class, with transparent payments. With a
permitted value pool, every check passes. Without one, the error is about the change modes, and not
about coinbase outputs. -/
example :
    (sourcesSearch twoTransparentPayments allPools .none).checkError? = none ∧
      (sourcesSearch twoTransparentPayments noPools .none).checkError? =
        some .noPotentialChangeMode := by
  decide

/-- The conditions of the failed check for every request with two transparent payments, by
`SearchContext.checkError?_eq_onlyCoinbaseSources_iff` and `SearchContext.not_notOnlyCoinbase_iff`:
if the error is that of the coinbase outputs, then every permitted transparent input class has
coinbase outputs, and the request has no value pool. -/
example (pools : PoolSet) (sources : TransparentSources)
    (h : (sourcesSearch twoTransparentPayments pools sources).checkError? =
      some .onlyCoinbaseSources) :
    (∀ t, sources.permitted t = true → t.coinbase = true) ∧
      ∀ x, (sourcesSearch twoTransparentPayments pools sources).requestPools x = false :=
  ((SearchContext.not_notOnlyCoinbase_iff _).mp
    ((SearchContext.checkError?_eq_onlyCoinbaseSources_iff _).mp h).2.2.2.2.2).2.2

/-- The transparent source classes of a request that permits P2PKH outputs with both coinbase
statuses. With transparent payments, the class of the coinbase outputs is no source class. With a
payment in Ironwood alone, both are source classes. A class that the spend policy does not permit is
never one, by `SearchContext.isSourceClass_eq_true_iff`. -/
example :
    let sources := classSources [p2pkh, p2pkhCoinbase]
    (sourcesSearch twoTransparentPayments allPools sources).isSourceClass p2pkh = true ∧
      (sourcesSearch twoTransparentPayments allPools sources).isSourceClass p2pkhCoinbase =
        false ∧
      (sourcesSearch ironwoodPayment allPools sources).isSourceClass p2pkhCoinbase = true ∧
      ∀ t, (sourcesSearch ironwoodPayment allPools .none).isSourceClass t ≠ true :=
  ⟨by decide, by decide, by decide, fun t h =>
    Bool.false_ne_true ((SearchContext.isSourceClass_eq_true_iff _ t).mp h).1⟩

/-! ## Ephemeral receivers -/

/-- The transparent sources with the permitted class of P2PKH outputs, `ephemeral` distinct
ephemeral receivers and `other` distinct other transparent receivers. -/
def receiverSources (ephemeral other : Nat) : TransparentSources :=
  { classSources [p2pkh] with ephemeralReceivers := ephemeral, otherReceivers := other }

/-- When a request names no ephemeral receiver, its value pools are the permitted value pools, by
`SearchContext.requestPools_of_no_ephemeral`. -/
example (pools : PoolSet) (other : Nat) :
    (sourcesSearch ironwoodPayment pools (receiverSources 0 other)).requestPools = pools :=
  SearchContext.requestPools_of_no_ephemeral rfl

/-- A request that names an ephemeral receiver together with another transparent receiver fails the
check: with a receiver that is not ephemeral, and with a second ephemeral receiver. A request that
names three transparent receivers and no ephemeral receiver passes. -/
example :
    (sourcesSearch ironwoodPayment noPools (receiverSources 1 1)).checkError? =
        some .ephemeralWithOtherReceiver ∧
      (sourcesSearch ironwoodPayment noPools (receiverSources 2 0)).checkError? =
        some .ephemeralWithOtherReceiver ∧
      (sourcesSearch ironwoodPayment allPools (receiverSources 0 3)).checkError? = none := by
  decide

/-- A request that names one ephemeral receiver and no other receiver passes the check of the
ephemeral receivers, whatever value pools the spend policy permits. -/
example (pools : PoolSet) :
    (sourcesSearch ironwoodPayment pools (receiverSources 1 0)).EphemeralAlone :=
  .inr ⟨rfl, rfl⟩

/-- A permitted value pool is no error for such a request. The spend policy permits Sapling. The
request passes every check, when Sapling is usable and when Ironwood alone is usable. Its only
potential attempt has no source value pool. -/
example :
    let sc := sourcesSearch ironwoodPayment (.single .sapling) (receiverSources 1 0)
    sc.checkError? = none ∧ { sc with usable := .single .ironwood }.checkError? = none ∧
      sc.potentialAttempts =
        [{ kind := .general, sources := fun _ => false, classes := [p2pkh] }] := by
  decide

/-- Coinbase outputs as the only permitted transparent sources of a request with two transparent
payments. The spend policy also permits Sapling. When the request names no ephemeral receiver, it
has Sapling as a value pool, and every check passes. A request that names an ephemeral receiver has
no value pool, so it fails the check of the coinbase outputs, with the error `onlyCoinbaseSources`.
With another receiver beside the ephemeral receiver, the request also fails the check of the
ephemeral receivers, whose error is `ephemeralWithOtherReceiver`. The check of the coinbase outputs
comes first, so the error of that request is `onlyCoinbaseSources` too. -/
example :
    let sc := fun ephemeral other =>
      sourcesSearch twoTransparentPayments (.single .sapling)
        { classSources [p2pkhCoinbase] with
          ephemeralReceivers := ephemeral, otherReceivers := other }
    (sc 0 1).checkError? = none ∧
      (sc 1 0).checkError? = some .onlyCoinbaseSources ∧
      ¬ (sc 1 1).NotOnlyCoinbase ∧ ¬ (sc 1 1).EphemeralAlone ∧
      (sc 1 1).checkError? = some .onlyCoinbaseSources := by
  decide

/-- A request that names one ephemeral receiver passes every check also when its spend policy
permits no value pool. The P2PKH class is a source class, so a potential attempt has it as its only
source, and the change strategy lists a change mode for this attempt. The check depends on no output
that the wallet holds. -/
example :
    let sc := sourcesSearch ironwoodPayment noPools (receiverSources 1 0)
    sc.checkError? = none ∧
      sc.potentialAttempts =
        [{ kind := .general, sources := fun _ => false, classes := [p2pkh] }] := by
  decide

/-- The same request, with one ephemeral receiver, whose spend policy permits no transparent input
class either. -/
def receiverAloneSearch : SearchContext :=
  sourcesSearch ironwoodPayment noPools { receiverSources 1 0 with permitted := fun _ => false }

/-- The request `receiverAloneSearch` has no source. The function for a request then returns the
error of the change modes, for all lists of change modes and all lists of the search, by
`SearchContext.not_hasPotentialChangeMode_of_no_source` and
`SearchContext.checkError?_eq_noPotentialChangeMode_iff`. -/
example (modes : AttemptKind → SourceSummary → List ChangeMode) (lists : SearchLists) :
    ({ receiverAloneSearch with
      listedModes := modes }).runRequest lists = .error .noPotentialChangeMode :=
  have h : let sc := receiverAloneSearch
      sc.PaysSomething ∧ sc.NoClosedPoolPayment ∧ sc.PaymentPoolsUsable ∧
        sc.RequiredBundlesUsable ∧ sc.PayoutsAboveRelayDust ∧ sc.NotOnlyCoinbase ∧
        sc.EphemeralAlone := by
    decide
  SearchContext.runRequest_of_checkError?_eq_some
    ((SearchContext.checkError?_eq_noPotentialChangeMode_iff _).mpr
      ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2.1, h.2.2.2.2.2.1, h.2.2.2.2.2.2,
        SearchContext.not_hasPotentialChangeMode_of_no_source (fun _ => rfl) fun _ => rfl⟩) lists

/-- The conditions of the failed check for every request, by
`SearchContext.checkError?_eq_ephemeralWithOtherReceiver_iff` and
`SearchContext.not_ephemeralAlone_iff`: a request with the error of the ephemeral receivers names an
ephemeral receiver. -/
example (sc : SearchContext) (h : sc.checkError? = some .ephemeralWithOtherReceiver) :
    1 ≤ sc.transparentSources.ephemeralReceivers :=
  ((SearchContext.not_ephemeralAlone_iff sc).mp
    ((SearchContext.checkError?_eq_ephemeralWithOtherReceiver_iff sc).mp h).2.2.2.2.2.2).1

/-! ## The order of the checks -/

/-- The errors of the seven checks after the check that the request pays something, in the order in
which the wallet makes the checks. A request that pays nothing has no payment, so the checks of the
payments cannot fail together with that first check. The error of the closed value pools holds
Sapling, the error of the payments holds Ironwood, and the error of the required bundles holds
Orchard. -/
def errorsInOrder : List RequestError :=
  [.closedPoolPayment .sapling, .paymentPoolNotUsable .ironwood, .requiredBundleNotUsable .orchard,
    .payoutBelowRelayDust, .onlyCoinbaseSources, .ephemeralWithOtherReceiver,
    .noPotentialChangeMode]

/-- A request in which the checks with the errors `errors` fail, for a list `errors` of errors of
`errorsInOrder`. An error that is not in `errorsInOrder`, such as one of these errors with another
value pool, does not change the request. The payouts are one payment in Sapling, one in Ironwood and
one transparent payment. For each error of `errors`, one part of the fixed context makes its check
fail: Sapling in the first stage of closure; Ironwood not usable; a padding that requires the bundle
of Orchard, which is not usable; a transparent payment of 53 in the place of one of 25,000; P2PKH
coinbase outputs as the only permitted sources; an ephemeral receiver beside another transparent
receiver; and a change strategy that lists no change mode. Without the error of the coinbase
outputs, the spend policy permits every value pool, and P2PKH outputs with both coinbase statuses.
With that error, the request has no value pool and no transparent source class, so the check of the
change modes fails too. -/
def failing (errors : List RequestError) : SearchContext :=
  { requestSearch with
    closures := Fun.update requestSearch.closures .sapling
      (if .closedPoolPayment .sapling ∈ errors then .firstStage else .notClosed)
    payouts := { ironwoodPayment with
      payments := Fun.update ironwoodPayment.payments .sapling [1_000]
      transparentPayments :=
        [⟨if .payoutBelowRelayDust ∈ errors then 53 else 25_000, p2pkhOutputSize⟩] }
    usable := PoolSet.ofBools true (decide (.requiredBundleNotUsable .orchard ∉ errors))
      (decide (.paymentPoolNotUsable .ironwood ∉ errors))
    layout := { nu8Layout with
      padding := Fun.update nu8Layout.padding .orchard
        (if .requiredBundleNotUsable .orchard ∈ errors then
          { bundleRequired := true, minimum := 2 } else .default) }
    permitted := fun _ => decide (.onlyCoinbaseSources ∉ errors)
    transparentSources :=
      { classSources (if .onlyCoinbaseSources ∈ errors then [p2pkhCoinbase]
          else [p2pkh, p2pkhCoinbase]) with
        ephemeralReceivers := if .ephemeralWithOtherReceiver ∈ errors then 1 else 0 }
    listedModes := fun k src =>
      if .noPotentialChangeMode ∈ errors then [] else requestSearch.listedModes k src }

/-- When no check fails, there is no error. Each of the errors of `errorsInOrder` is the error of
the first check that fails for some request. -/
example :
    (failing []).checkError? = none ∧
      ∀ e ∈ errorsInOrder, (failing [e]).checkError? = some e := by
  decide

/-- Whether each of the seven checks after the check that the request pays something passes, in the
order in which the wallet makes the checks. The argument `sc` is the fixed context. The result has
`true` for a check that passes, and `false` for a check that fails. -/
def passed (sc : SearchContext) : List Bool :=
  [decide sc.NoClosedPoolPayment, decide sc.PaymentPoolsUsable, decide sc.RequiredBundlesUsable,
    decide sc.PayoutsAboveRelayDust, decide sc.NotOnlyCoinbase, decide sc.EphemeralAlone,
    decide sc.HasPotentialChangeMode]

/-- The checks that fail in the request `failing [e]`, for each error `e` of `errorsInOrder`. In the
request with the error of the coinbase outputs, two checks fail: that check, and the check of the
change modes, because the spend policy permits no value pool. In each of the other requests, the
check of the error alone fails. -/
example :
    errorsInOrder.map (fun e => passed (failing [e])) =
      [[false, true, true, true, true, true, true],
        [true, false, true, true, true, true, true],
        [true, true, false, true, true, true, true],
        [true, true, true, false, true, true, true],
        [true, true, true, true, false, true, false],
        [true, true, true, true, true, false, true],
        [true, true, true, true, true, true, false]] := by
  decide

/-- The checks that fail in the request `failing [pair.1, pair.2]`, for each adjacent pair `pair` of
`errorsInOrder`: both checks of the pair. With the check of the coinbase outputs, the check of the
change modes fails too. -/
example :
    (errorsInOrder.zip errorsInOrder.tail).map
        (fun pair => passed (failing [pair.1, pair.2])) =
      [[false, false, true, true, true, true, true],
        [true, false, false, true, true, true, true],
        [true, true, false, false, true, true, true],
        [true, true, true, false, false, true, false],
        [true, true, true, true, false, false, false],
        [true, true, true, true, true, false, false]] := by
  decide

/-- For each adjacent pair of `errorsInOrder`, the error is that of the first check of the pair, and
the function for a request returns it. -/
example :
    ∀ pair ∈ errorsInOrder.zip errorsInOrder.tail,
      (failing [pair.1, pair.2]).checkError? = some pair.1 ∧
        ((failing [pair.1, pair.2]).runRequest (oneIronwood 60_000)).map (fun _ => ()) =
          .error pair.1 := by
  decide

end InputSelection.Examples.TransparentCheckCases
