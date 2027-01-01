import InputSelection.StrategyRequest
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the error of a change memo

Requests of an account that can receive shielded change in no value pool, with P2PKH outputs as the
only sources, with and without a change memo: the error of the change memo, and the error of an
earlier check. A request without a source has the error of the change modes. An account that can
receive change in every value pool has the error of the change memo with the policy
`requireTransparentChange`, and the error of the coinbase outputs when they are the only permitted
sources. One example has the lists of change modes for the two orders of the change memo and the
change strategy. The module also has the theorems about these errors, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.MemoErrorCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodPayment)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase p2pkhMode classSources twoTransparentPayments)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith noPools withoutNotes)
open InputSelection.Examples.NoChangeFixtures (noChangeSearch noChangeThenP2pkh noChangeLast)
open InputSelection.Examples.OutputSetFixtures (outputLists)

/-- The fixed context `noChangeSearch` with the payouts `payouts` and P2PKH outputs as the only
sources. The account can receive shielded change in no value pool. -/
def memoSearch (payouts : Payouts) : SearchContext :=
  { noChangeSearch .reject 1_000 with
    payouts := payouts
    permitted := noPools
    transparentSources := classSources [p2pkh] }

/-- A request with two transparent payments. With a change memo, the change strategy lists shielded
change alone, and the account can receive none, so the error is that of the change memo. Without
the change memo, it lists no change output and P2PKH change, and the checks pass. The function for
the request, its report and its proposal return the same error. -/
example :
    let sc := (memoSearch twoTransparentPayments).withMemo true
    let s := strategyWith .transparentChangeAllowed
    let lists := outputLists []
    sc.checkErrorFor? s = some .noChangeOutputForMemo ∧
      (sc.withMemo false).checkErrorFor? s = none ∧
      (sc.runRequestFor s lists).map SearchRun.outcome = .error .noChangeOutputForMemo ∧
      sc.runRequestReportFor s lists = .error .noChangeOutputForMemo ∧
      sc.proposeRequestFor s lists (fun _ => none) none = .error .noChangeOutputForMemo := by
  decide

/-- The order of the change memo and the change strategy, for a transaction that spends P2PKH
outputs alone. The request is the one above. When the change strategy comes first, the fixed context
keeps the lists for a request without a change memo: a change mode without a change output, and
P2PKH change. The check of the change modes then passes. When the change memo comes first, the list
is empty, and the check fails. The second order gives the lists of the change strategy for the
request with the change memo. It is the order in the functions for a request, such as
`SearchContext.checkErrorFor?`. -/
example :
    let sc := memoSearch twoTransparentPayments
    let s := strategyWith .transparentChangeAllowed
    ((sc.withStrategy s).withMemo true).listedModes .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] ∧
      ((sc.withStrategy s).withMemo true).checkError? = none ∧
      ((sc.withMemo true).withStrategy s).listedModes .general (withoutNotes false) = [] ∧
      ((sc.withMemo true).withStrategy s).checkError? = some .noPotentialChangeMode := by
  decide

/-- A request with a payment of 40,000 in Ironwood, and the policy `shieldChange`. With a change
memo, the list is empty, and the error is that of the change memo. Without it, the list is a change
mode without a change output alone, and the checks pass. -/
example :
    let sc := memoSearch ironwoodPayment
    let s := strategyWith .shieldChange
    (sc.withMemo true).checkErrorFor? s = some .noChangeOutputForMemo ∧
      (sc.withStrategy s).listedModes .general (withoutNotes false) = [noChangeLast] ∧
      sc.checkErrorFor? s = none := by
  decide

/-- The policy `requireTransparentChange` and a change memo, for an account that can receive change
in every value pool. The request has the error of the change memo, because the change strategy lists
no shielded change. Without the change memo, the checks pass. With the policy
`transparentChangeAllowed`, the checks pass with the change memo too. -/
example :
    let sc := { memoSearch ironwoodPayment with canReceiveChange := fun _ => true }
    (sc.withMemo true).checkErrorFor? (strategyWith .requireTransparentChange) =
        some .noChangeOutputForMemo ∧
      sc.checkErrorFor? (strategyWith .requireTransparentChange) = none ∧
      (sc.withMemo true).checkErrorFor? (strategyWith .transparentChangeAllowed) = none := by
  decide

/-- Coinbase outputs as the only permitted sources, no permitted value pool, a change memo and a
payment in Ironwood, for an account that can receive change in every value pool. With the policy
`requireTransparentChange`, the request fails two checks: that of the coinbase outputs, and that of
the change modes. The first of the two comes earlier, so the error is that of the coinbase outputs,
and not that of the change memo. With the policy `transparentChangeAllowed`, every check passes. -/
example :
    let sc := { (memoSearch ironwoodPayment).withMemo true with
      canReceiveChange := fun _ => true
      transparentSources := classSources [p2pkhCoinbase] }
    let require := sc.withStrategy (strategyWith .requireTransparentChange)
    sc.checkErrorFor? (strategyWith .requireTransparentChange) = some .onlyCoinbaseSources ∧
      ¬ require.NotOnlyCoinbase ∧ ¬ require.HasPotentialChangeMode ∧
      sc.checkErrorFor? (strategyWith .transparentChangeAllowed) = none := by
  decide

/-- Every request with a change memo and the policy `requireTransparentChange` fails the check of
the change modes, by `SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`. -/
example (sc : SearchContext) (s : ChangeStrategy) (hp : s.policy = .requireTransparentChange) :
    ¬ ((sc.withMemo true).withStrategy s).HasPotentialChangeMode :=
  SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange hp rfl

/-- The error of the change modes. The request has no source class, and the spend policy permits no
value pool. So it has no potential attempt, and the error is the same with a change memo and without
one. -/
example :
    let sc := { memoSearch ironwoodPayment with transparentSources := classSources [] }
    sc.potentialAttempts = [] ∧
      ∀ hasMemo, (sc.withMemo hasMemo).checkErrorFor? (strategyWith .shieldChange) =
        some .noPotentialChangeMode := by
  decide

/-- The error of the change modes means that the request with the change strategy has no potential
attempt, for every change strategy, with and without a change memo, by
`SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`. -/
example (sc : SearchContext) (s : ChangeStrategy)
    (h : sc.checkErrorFor? s = some .noPotentialChangeMode) :
    (sc.withStrategy s).potentialAttempts = [] :=
  ((sc.checkErrorFor?_eq_noPotentialChangeMode_iff s).mp h).2

/-- With a change memo, an earlier check that fails keeps its error: here Ironwood holds a payment
and is not usable. -/
example :
    { (memoSearch ironwoodPayment).withMemo true with usable := noPools }.checkErrorFor?
      (strategyWith .transparentChangeAllowed) = some (.paymentPoolNotUsable .ironwood) := by
  decide

/-- The errors of a request, by `SearchContext.checkErrorFor?_eq_noChangeOutputForMemo_iff`,
`SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`,
`SearchContext.checkErrorFor?_eq_some_iff_of_ne` and `SearchContext.checkErrorFor?_eq_none_iff`: the
error of the change memo and the error of the change modes both mean that the last check fails, the
error of the relay dust threshold is that of the fixed context with the lists of the change
strategy, and no error means that every check passes. -/
example (sc : SearchContext) (s : ChangeStrategy) :
    ((sc.checkErrorFor? s = some .noChangeOutputForMemo ∨
        sc.checkErrorFor? s = some .noPotentialChangeMode) →
        (sc.withStrategy s).checkError? = some .noPotentialChangeMode) ∧
      (sc.checkErrorFor? s = some .payoutBelowRelayDust ↔
        (sc.withStrategy s).checkError? = some .payoutBelowRelayDust) ∧
      (sc.checkErrorFor? s = none → (sc.withStrategy s).HasPotentialChangeMode) :=
  ⟨fun h => h.elim (fun h => ((sc.checkErrorFor?_eq_noChangeOutputForMemo_iff s).mp h).1)
      fun h => ((sc.checkErrorFor?_eq_noPotentialChangeMode_iff s).mp h).1,
    sc.checkErrorFor?_eq_some_iff_of_ne s (by decide) (by decide),
    fun h => ((sc.checkErrorFor?_eq_none_iff s).mp h).hasPotentialChangeMode⟩

/-- The error of an earlier check stays, by `SearchContext.strategyError_eq_iff`. -/
example (sc : SearchContext) (s : ChangeStrategy) (x : Pool) :
    sc.strategyError s (.closedPoolPayment x) = .closedPoolPayment x :=
  (sc.strategyError_eq_iff s _ _).mpr (.inr ⟨(fun h => nomatch h), rfl⟩)

/-- Without a change memo, the error of the change memo never occurs, by
`SearchContext.checkErrorFor?_of_not_hasMemo` and
`SearchContext.checkError?_ne_noChangeOutputForMemo`. -/
example (sc : SearchContext) (policy : TransparentChangePolicy) :
    (sc.withMemo false).checkErrorFor? (strategyWith policy) ≠ some .noChangeOutputForMemo := by
  rw [SearchContext.checkErrorFor?_of_not_hasMemo _ rfl]
  exact SearchContext.checkError?_ne_noChangeOutputForMemo _

/-- To take the change memo away twice is to take it away once, by
`SearchContext.withMemo_eq_self`. -/
example (sc : SearchContext) : (sc.withMemo false).withMemo false = sc.withMemo false :=
  SearchContext.withMemo_eq_self rfl

/-- In the first request, no change mode that the change strategy lists without the change memo has
a shielded change output, by `SearchContext.changePool_eq_none_of_noChangeOutputForMemo`. -/
example {p : PotentialAttempt}
    (hp : p ∈ (((memoSearch twoTransparentPayments).withMemo true).withStrategy
      (strategyWith .transparentChangeAllowed)).potentialAttempts)
    {m : ChangeMode}
    (hm : m ∈ ((((memoSearch twoTransparentPayments).withMemo true).withMemo false).withStrategy
      (strategyWith .transparentChangeAllowed)).listedModes p.kind
        p.sourceSummary) : changePool m.destination = none :=
  SearchContext.changePool_eq_none_of_noChangeOutputForMemo (by decide) hp hm

/-- A request that has a value has it with the function for the fixed context with the lists of the
change strategy, by `SearchContext.runRequestFor_eq_ok_iff`; a failed test of the range keeps its
error, by `SearchContext.runRequestFor_eq_error_iff`; and the report and the proposal come from that
value, by `SearchContext.runRequestReportFor_eq` and `SearchContext.proposeRequestFor_eq`. -/
example (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists) :
    (∀ r, sc.runRequestFor s lists = .ok r →
        sc.runRequestReportFor s lists = .ok ((sc.withStrategy s).reportOutcome lists r) ∧
          (sc.withStrategy s).runRequest lists = .ok r ∧
          sc.proposeRequestFor s lists (fun _ => none) none =
            .ok ((sc.withStrategy s).finishOutcome lists (fun _ => none) none
              ((sc.withStrategy s).reportOutcome lists r))) ∧
      ((sc.withStrategy s).PassesChecks → (sc.withStrategy s).passesRange lists = false →
        sc.runRequestFor s lists = .error .inputsOutOfRange) := by
  refine ⟨fun r h => ?_, fun hc hr =>
    (sc.runRequestFor_eq_error_iff s lists _).mpr (.inr ⟨rfl, hc, hr⟩)⟩
  have hreport : sc.runRequestReportFor s lists =
      .ok ((sc.withStrategy s).reportOutcome lists r) := by
    rw [sc.runRequestReportFor_eq, h]
    rfl
  refine ⟨hreport, (sc.runRequestFor_eq_ok_iff s lists r).mp h, ?_⟩
  rw [sc.proposeRequestFor_eq, hreport]
  rfl

end InputSelection.Examples.MemoErrorCases
