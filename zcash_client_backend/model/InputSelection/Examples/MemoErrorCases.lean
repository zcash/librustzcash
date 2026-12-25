import InputSelection.StrategyRequest
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the error of a change memo

Requests of an account that can receive shielded change in no value pool, with P2PKH outputs as the
only sources, with and without a change memo: the error of the change memo, the error of the change
modes, and the error of an earlier check. The module also has the theorems about these errors,
instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.MemoErrorCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodPayment)
open InputSelection.Examples.TransparentFixtures (p2pkh classSources twoTransparentPayments)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith noPools)
open InputSelection.Examples.NoChangeFixtures (noChangeSearch)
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
    let sc := memoSearch twoTransparentPayments
    let s := strategyWith .transparentChangeAllowed true
    let lists := outputLists []
    sc.checkErrorFor? s = some .noChangeOutputForMemo ∧
      sc.checkErrorFor? s.withoutMemo = none ∧
      (sc.runRequestFor s lists).map SearchRun.outcome = .error .noChangeOutputForMemo ∧
      sc.runRequestReportFor s lists = .error .noChangeOutputForMemo ∧
      sc.proposeRequestFor s lists (fun _ => none) none = .error .noChangeOutputForMemo := by
  decide

/-- A request with a payment of 40,000 in Ironwood, and the policy `shieldChange`. The change
strategy lists shielded change alone, with a change memo and without one, so the error is that of
the change modes in both cases. -/
example :
    ∀ hasMemo, (memoSearch ironwoodPayment).checkErrorFor? (strategyWith .shieldChange hasMemo) =
      some .noPotentialChangeMode := by
  decide

/-- With a change memo, an earlier check that fails keeps its error: here Ironwood holds a payment
and is not usable. -/
example :
    { memoSearch ironwoodPayment with usable := noPools }.checkErrorFor?
      (strategyWith .transparentChangeAllowed true) = some .paymentPoolNotUsable := by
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
example (sc : SearchContext) (s : ChangeStrategy) :
    sc.strategyError s .closedPoolPayment = .closedPoolPayment :=
  (sc.strategyError_eq_iff s _ _).mpr (.inr ⟨by decide, rfl⟩)

/-- Without a change memo, the error of the change memo never occurs, by
`SearchContext.checkErrorFor?_of_not_hasMemo` and
`SearchContext.checkError?_ne_noChangeOutputForMemo`. -/
example (sc : SearchContext) (policy : TransparentChangePolicy) :
    sc.checkErrorFor? (strategyWith policy false) ≠ some .noChangeOutputForMemo := by
  rw [sc.checkErrorFor?_of_not_hasMemo rfl]
  exact SearchContext.checkError?_ne_noChangeOutputForMemo _

/-- To take the change memo away twice is to take it away once, by
`ChangeStrategy.withoutMemo_eq_self`. -/
example (s : ChangeStrategy) : s.withoutMemo.withoutMemo = s.withoutMemo :=
  ChangeStrategy.withoutMemo_eq_self rfl

/-- In the first request, no change mode that the change strategy lists without the change memo has
a shielded change output, by `SearchContext.changePool_eq_none_of_noChangeOutputForMemo`. -/
example {p : PotentialAttempt} (hp : p ∈ (memoSearch twoTransparentPayments).potentialAttempts)
    {m : ChangeMode}
    (hm : m ∈ ((memoSearch twoTransparentPayments).withStrategy
      (strategyWith .transparentChangeAllowed true).withoutMemo).listedModes p.kind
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
