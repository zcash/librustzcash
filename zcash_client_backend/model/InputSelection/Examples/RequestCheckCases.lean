import InputSelection.FailureReport
import InputSelection.RequestSound
import InputSelection.Examples.Fixtures

/-!
# Examples for the checks of a request about value pools

The check of a request that every value pool whose bundle the padding of the caller requires is
usable (`SearchContext.RequiredBundlesUsable`), and its error
(`RequestError.requiredBundleNotUsable`). The module also has examples of the errors of the two
checks about the payments in the value pools, which come before it, for a payment in a closed value
pool (`RequestError.closedPoolPayment`) and in a value pool that is not usable
(`RequestError.paymentPoolNotUsable`), with the value pool that each error holds. The wallet routes
no payment to a value pool of either kind, so the routing does not produce the fixed contexts of the
examples of these two errors. The examples use the fixed context `requestSearch` of the module
`Fixtures`, with other paddings, payouts, closure states and usable value pools:

* two value pools fail the check, and the error holds the first in the pool order;
* the check and the check of the change modes both fail, and the error of the check of the required
  bundles is the result;
* a payment is in a value pool that is not usable, and a required bundle is in another, and the
  error of the payment is the result;
* the padding requires the bundle of a value pool whose bundle has separate spends and outputs, and
  the check passes;
* the value pool of the error of a payment: the check of the closed value pools before that of the
  usable value pools, two value pools that fail one check, a payment of the value zero, and the
  three errors that hold a value pool, in their order;
* the error of one check, and the checks before the one whose error is the result;
* the padding requires the bundle of a usable value pool that the transaction does not otherwise
  use, and the search has a result whose fee and layout include the bundle;
* the checks pass for that request, for every dust action;
* the layout of every result has an empty bundle in a value pool that is not usable, for the lists
  of a view.

The root module `InputSelection` and the model modules import no example module. `lake build`
checks every example module.
-/

namespace InputSelection.Examples.RequestCheckCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne saplingOne countsOf nu8Layout zat note unlockedLists notesOf allPools
    requestSearch payIronwood saplingPayment)

/-! ## Fixed contexts -/

/-- The padding that requires the bundle, with the minimum 2. -/
def requiredTwo : BundlePadding := { bundleRequired := true, minimum := 2 }

/-- The layout context `nu8Layout` with the padding `requiredTwo` for the value pools for which
`required` is `true`, and the default padding for the others. -/
def requiredLayout (required : PoolSet) : LayoutContext :=
  { nu8Layout with padding := fun x => if required x then requiredTwo else .default }

/-- The value pools Orchard and Ironwood. -/
def orchardAndIronwood : PoolSet := PoolSet.ofBools false true true

/-- The fixed context `requestSearch` with one payment of 40,000 in Sapling, Sapling the only usable
and permitted value pool and the only value pool in which the account can receive change, one
change output in Sapling for every attempt, and a padding that requires the bundles of Orchard and
of Ironwood. -/
def twoFailSearch : SearchContext :=
  { requestSearch with
    payouts := saplingPayment
    usable := PoolSet.single .sapling
    canReceiveChange := PoolSet.single .sapling
    permitted := PoolSet.single .sapling
    layout := requiredLayout orchardAndIronwood
    listedModes := fun _ _ => [saplingOne] }

/-! ## The check and its error -/

/-- Two value pools fail the check. The padding requires the bundles of Orchard and of Ironwood, and
neither is usable. The first value pool in the pool order that fails is Orchard, and the error of
the request holds Orchard. -/
example :
    (∀ x ∈ [Pool.orchard, .ironwood],
      (twoFailSearch.layout.style x).requiresBundle (twoFailSearch.layout.padding x) = true ∧
        twoFailSearch.usable x = false) ∧
      twoFailSearch.firstRequiredNotUsable? = some .orchard ∧
      twoFailSearch.checkError? = some (.requiredBundleNotUsable .orchard) ∧
      twoFailSearch.runRequestReport (unlockedLists (fun _ => []) (fun _ => [])) =
        .error (.requiredBundleNotUsable .orchard) := by
  decide

/-- The check of the required bundles comes before the check of the change modes. With a change
strategy that lists no change mode, both checks fail, and the error of the request is the error of
the required bundles. -/
example :
    let sc : SearchContext := { twoFailSearch with listedModes := fun _ _ => [] }
    ¬ sc.HasPotentialChangeMode ∧ ¬ sc.RequiredBundlesUsable ∧
      sc.checkError? = some (.requiredBundleNotUsable .orchard) := by
  decide

/-- The check that every value pool that holds a payment is usable comes before the check of the
required bundles. With the payment of 40,000 in Ironwood, which is not usable, both checks fail,
and the error of the request is the error of the payment. -/
example :
    let sc : SearchContext := { twoFailSearch with payouts := requestSearch.payouts }
    ¬ sc.PaymentPoolsUsable ∧ ¬ sc.RequiredBundlesUsable ∧
      sc.checkError? = some (.paymentPoolNotUsable .ironwood) := by
  decide

/-- A builder takes no padding argument for a bundle with separate spends and outputs. A padding
that requires the Sapling bundle, where Sapling is not usable, does not fail the check: every check
of the request passes. -/
example :
    let sc : SearchContext :=
      { requestSearch with
        usable := orchardAndIronwood
        canReceiveChange := orchardAndIronwood
        permitted := orchardAndIronwood
        layout := requiredLayout (PoolSet.single .sapling) }
    sc.layout.padding .sapling = requiredTwo ∧ sc.usable .sapling = false ∧
      sc.RequiredBundlesUsable ∧ sc.checkError? = none := by
  decide

/-! ## The value pool of the error of a payment -/

/-- The fixed context `requestSearch` with the payments `payments`, the closure states `closures`
and the usable value pools `usable`. -/
def paymentsIn (payments : Pool → List Nat) (closures : PoolClosures) (usable : PoolSet) :
    SearchContext :=
  { requestSearch with
    payouts := { requestSearch.payouts with payments := payments }
    closures := closures
    usable := usable }

/-- The closure states with the value pools of `pools` in the first stage of closure, and the other
value pools open. -/
def firstStageIn (pools : PoolSet) : PoolClosures :=
  fun x => if pools x then .firstStage else .notClosed

/-- The check of the closed value pools comes before that of the usable value pools, also when its
value pool comes later in the pool order. Sapling holds a payment, is open and is not usable.
Ironwood holds a payment, is usable and is in the first stage of closure. The error is that of the
closed value pools, with Ironwood. With Ironwood open, the error is that of the usable value pools,
with Sapling. -/
example :
    let payments : Pool → List Nat := fun | .sapling => [1_000] | .ironwood => [40_000] | _ => []
    (paymentsIn payments (firstStageIn (.single .ironwood)) orchardAndIronwood).checkError? =
        some (.closedPoolPayment .ironwood) ∧
      (paymentsIn payments (firstStageIn fun _ => false) orchardAndIronwood).checkError? =
        some (.paymentPoolNotUsable .sapling) := by
  decide

/-- Two value pools fail one check, and the error holds the first of them in the pool order. Orchard
and Ironwood hold a payment. With both in the first stage of closure, the error is that of the
closed value pools, with Orchard. With both open and not usable, the error is that of the usable
value pools, with Orchard. Sapling is in the first stage of closure or not usable too, and holds no
payment. -/
example :
    let payments : Pool → List Nat := fun | .sapling => [] | _ => [40_000]
    (paymentsIn payments (firstStageIn allPools) allPools).checkError? =
        some (.closedPoolPayment .orchard) ∧
      (paymentsIn payments (firstStageIn fun _ => false) (fun _ => false)).checkError? =
        some (.paymentPoolNotUsable .orchard) := by
  decide

/-- A payment of the value zero alone in a value pool that fails a check. With Orchard in the first
stage of closure, the error is that of the closed value pools. With Orchard open and not usable, the
error is that of the usable value pools. Both hold Orchard. -/
example :
    let payments : Pool → List Nat := fun | .orchard => [0] | _ => []
    (paymentsIn payments (firstStageIn (.single .orchard)) allPools).checkError? =
        some (.closedPoolPayment .orchard) ∧
      (paymentsIn payments (firstStageIn fun _ => false)
        (PoolSet.ofBools true false true)).checkError? = some (.paymentPoolNotUsable .orchard) := by
  decide

/-- The three checks with a value pool in their errors, in their order. The first request fails all
three checks, and each further request is that request without the payments in the value pool of the
error before. Each request has a ZIP 233 amount of 1,000, so it pays something without a payment
too. The padding requires the bundle of Orchard, which is not usable. Sapling is in the first stage
of closure, and Ironwood is not usable. With payments in Sapling and Ironwood, the error is that of
the closed value pools, with Sapling. Without the payment in Sapling, it is that of the usable value
pools, with Ironwood. Without a payment in a value pool, it is that of the required bundles, with
Orchard. -/
example :
    let search : (Pool → List Nat) → SearchContext := fun payments =>
      { paymentsIn payments (firstStageIn (.single .sapling)) (.single .sapling) with
        payouts :=
          { requestSearch.payouts with payments := payments, zip233Amount := 1_000 }
        layout := requiredLayout (.single .orchard) }
    (search fun | .orchard => [] | _ => [1_000]).checkError? =
        some (.closedPoolPayment .sapling) ∧
      (search fun | .ironwood => [1_000] | _ => []).checkError? =
        some (.paymentPoolNotUsable .ironwood) ∧
      (search fun _ => []).checkError? = some (.requiredBundleNotUsable .orchard) := by
  decide

/-- The value pool of each error, for every fixed context `sc`, by the theorem of
`RequestCheckOrder` for the error and the theorem of `RequestChecks` for its value pool. The value
pool of the error of the closed value pools is in the first or the second stage of closure and holds
a payment. The value pool of the error of the usable value pools holds a payment, is not usable, and
is in neither of these stages. The value pool of the error of the required bundles is not usable. -/
example (sc : SearchContext) (x : Pool) :
    (sc.checkError? = some (.closedPoolPayment x) →
        (sc.closures x = .firstStage ∨ sc.closures x = .secondStage) ∧
          0 < sc.payouts.paymentCount x) ∧
      (sc.checkError? = some (.paymentPoolNotUsable x) →
        (0 < sc.payouts.paymentCount x ∧ sc.usable x = false) ∧
          ¬ (sc.closures x = .firstStage ∨ sc.closures x = .secondStage)) ∧
      (sc.checkError? = some (.requiredBundleNotUsable x) → sc.usable x = false) := by
  refine ⟨fun h => ?_, fun h => ?_, fun h => ?_⟩
  · exact ((sc.firstClosedPoolPayment?_eq_some_iff x).mp
      ((sc.checkError?_eq_closedPoolPayment_iff x).mp h).2).1
  · obtain ⟨_, hclosed, hfirst⟩ := (sc.checkError?_eq_paymentPoolNotUsable_iff x).mp h
    have hpay := ((sc.firstPaymentNotUsable?_eq_some_iff x).mp hfirst).1
    exact ⟨hpay, fun hstage => Nat.ne_of_gt hpay.1 (hclosed x hstage)⟩
  · exact ((sc.firstRequiredNotUsable?_eq_some_iff x).mp
      ((sc.checkError?_eq_requiredBundleNotUsable_iff x).mp h).2.2.2).1.2

/-! ## The error of the first check that fails -/

/-- The error of one check, by `RequestError.unless_eq_none_iff` and
`RequestError.unless_eq_some_iff`: none for a check that passes, and the error of the check for a
check that fails. -/
example :
    RequestError.unless requestSearch.PayoutsAboveRelayDust .payoutBelowRelayDust = none ∧
      RequestError.unless twoFailSearch.RequiredBundlesUsable .inputsOutOfRange =
        some .inputsOutOfRange :=
  ⟨RequestError.unless_eq_none_iff.mpr (by decide),
    RequestError.unless_eq_some_iff.mpr ⟨by decide, rfl⟩⟩

/-- A fixed context with the error of the change modes passes the check of the required bundles, by
`SearchContext.checkError?_eq_some_iff`, for every fixed context `sc`. -/
example (sc : SearchContext) (h : sc.checkError? = some .noPotentialChangeMode) :
    sc.RequiredBundlesUsable := by
  rcases (sc.checkError?_eq_some_iff _).mp h with ⟨_, h⟩ | ⟨_, h⟩
  · nomatch h
  rcases h with ⟨_, h⟩ | ⟨_, h⟩
  · nomatch h
  rcases h with ⟨_, h⟩ | ⟨_, h⟩
  · nomatch h
  rcases h with ⟨_, _, h⟩ | ⟨h, _⟩
  · nomatch h
  · exact h

/-! ## A required bundle in a usable value pool -/

/-- The fixed context `requestSearch` with the standard ZIP 317 rule with the marginal fee 5,000. -/
def zip317Search : SearchContext :=
  { requestSearch with feeRule := .standard 5_000 .standardBeforeNU8 }

/-- The fixed context `zip317Search` with a padding that requires the Orchard bundle, Orchard and
Ironwood the usable value pools and the value pools in which the account can receive change, and
Ironwood the only permitted value pool. Sapling is not usable. -/
def orchardRequiredSearch : SearchContext :=
  { zip317Search with
    layout := requiredLayout (PoolSet.single .orchard)
    usable := orchardAndIronwood
    canReceiveChange := orchardAndIronwood
    permitted := PoolSet.single .ironwood }

/-- The fixed context `orchardRequiredSearch` has the guarantees, by `decide`. -/
theorem orchardRequiredSearch_guarantees : orchardRequiredSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of 70,000. -/
def ironwoodLists : SearchLists :=
  unlockedLists (notesOf [] [] [note 70_000 0]) (notesOf [] [] [note 70_000 0])

/-- A required bundle in a usable value pool that the transaction does not otherwise use. Orchard
is usable, so the check passes, although Orchard is not permitted and has no note. Under the
default padding, the note of 70,000 covers the payment of 40,000, the fee 10,000 for 2 Ironwood
actions, and the change 20,000. With the padding that requires the Orchard bundle, the layout of
the result has an Orchard bundle of 2 dummy actions without a spend and without a real output, and
the fee is 20,000 for 4 logical actions. -/
example :
    orchardRequiredSearch.RequiredBundlesUsable ∧
      zip317Search.runRequestReport ironwoodLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 70_000 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 20_000], feePaid := zat 10_000 } }) ∧
      orchardRequiredSearch.runRequestReport ironwoodLists =
        .ok (.result
          { attempt := payIronwood, notes := notesOf [] [] [note 70_000 0],
            changeMode := ironwoodOne,
            balance := { changeValues := [zat 10_000], feePaid := zat 20_000 } }) ∧
      (orchardRequiredSearch.layout.layout (orchardRequiredSearch.attemptContext payIronwood)
        ironwoodOne (countsOf 0 0 1)).shielded .orchard = BundleLayout.ofActions 0 0 2 := by
  decide

/-- The checks of the request pass for `orchardRequiredSearch`, by
`SearchContext.passesChecks_of_mem_attempts`: the fixed context has the guarantees, the request pays
something, the required bundle is usable, the request has no transparent output and names no
transparent source, and the list of the attempts has the attempt `payIronwood`. They pass for every
dust action too, by `SearchContext.passesChecks_withDustAction`, and no check has an error, by
`SearchContext.checkError?_eq_none_iff`. -/
example (action : DustAction) :
    (orchardRequiredSearch.withDustAction action).checkError? = none :=
  (SearchContext.checkError?_eq_none_iff _).mpr
    ((orchardRequiredSearch.passesChecks_withDustAction action).mpr
      (SearchContext.passesChecks_of_mem_attempts orchardRequiredSearch_guarantees (by decide)
        (by decide) (by decide) (by decide) (by decide) (lists := ironwoodLists) (a := payIronwood)
        (by decide)))

/-- The view: one unlocked Ironwood note of 70,000, and no note in Sapling and Orchard. -/
def ironwoodView : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note 70_000 0]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The lists of the view agree with the view. -/
theorem ironwoodView_agreesWith :
    (ironwoodView.searchLists orchardRequiredSearch.params).AgreesWith ironwoodView
      orchardRequiredSearch.params :=
  WalletView.searchLists_agreesWith _ _

/-- No bundle in a value pool that is not usable, by
`SearchContext.runRequest_result_noBundle_of_notUsable` with the guarantees of
`orchardRequiredSearch` and the lists of `ironwoodView`. Sapling is not usable. For every result of
the function for a request, the Sapling bundle of the layout of the result is
`BundleLayout.empty`. -/
example (r : SearchRun) (a : Attempt) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance)
    (h : orchardRequiredSearch.runRequest (ironwoodView.searchLists orchardRequiredSearch.params) =
      .ok r)
    (hr : r.outcome = .result a notes m b) :
    (orchardRequiredSearch.layout.layout (orchardRequiredSearch.attemptContext a) m
      (Candidate.ofNotes notes).counts).shielded .sapling = BundleLayout.empty :=
  SearchContext.runRequest_result_noBundle_of_notUsable orchardRequiredSearch_guarantees
    ironwoodView_agreesWith h hr .sapling rfl

end InputSelection.Examples.RequestCheckCases
