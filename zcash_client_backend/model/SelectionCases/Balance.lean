import InputSelection.Balance
import SelectionCases.Context
import SelectionCases.EntryPoint

/-!
# The entry point `balanceInMode`

This module defines the arguments of `balanceInMode` as one value (`BalanceCall`) with its decoder
(`balanceCall`), the encoder and the decoder of a result of `balanceInMode`
(`encodeBalanceResult`, `balanceResult`), and the entry point (`balanceEntryPoint`).

Two fields of the context are functions that a case does not give in full:

* A case gives no mode fee. The decoder of the arguments uses a context whose mode fee is 0 for
  every change mode and all spend counts. The theorem `balanceInMode_eq_of_modeFee` states that the
  result of `balanceInMode` is the same for every mode fee of the context.
* A case gives the listed change modes for one source summary alone, that of the candidate of the
  inputs. The decoder uses a context that lists these change modes for every source summary. By the
  theorem `balanceInMode_eq_of_changeModes`, the result of `balanceInMode` depends on the listed
  change modes of the context only through those for that source summary.
-/

namespace SelectionCases

open InputSelection
open Lean (Json)

/-- The result of `balanceInMode` does not depend on the mode fee of the context. The argument `ctx`
is the context, and `modeFee` is another mode fee. The other arguments are those of
`balanceInMode`. -/
theorem balanceInMode_eq_of_modeFee (ctx : RuleContext)
    (modeFee : ChangeMode → SpendCounts → Nat) (m : ChangeMode) (inputs : BalanceInputs)
    (fee? aux? : Option Zatoshis) :
    balanceInMode { ctx with modeFee := modeFee } m inputs fee? aux? =
      balanceInMode ctx m inputs fee? aux? :=
  rfl

/-- The result of `balanceInMode` depends on the listed change modes of the context only through
those for the source summary of the candidate of the inputs. The argument `ctx` is the context, and
`changeModes` gives other listed change modes. The other arguments are those of `balanceInMode`. Let
`changeModes` and `ctx.changeModes` have the same value at the source summary of
`inputs.toCandidate`, which is the only source summary in the definition of rule V3 (`RuleV3`) for
this candidate. Then `balanceInMode` returns the same result for the two contexts. -/
theorem balanceInMode_eq_of_changeModes (ctx : RuleContext)
    (changeModes : SourceSummary → List ChangeMode) (m : ChangeMode) (inputs : BalanceInputs)
    (fee? aux? : Option Zatoshis)
    (h : changeModes inputs.toCandidate.sourceSummary =
      ctx.changeModes inputs.toCandidate.sourceSummary) :
    balanceInMode { ctx with changeModes := changeModes } m inputs fee? aux? =
      balanceInMode ctx m inputs fee? aux? := by
  have hiff : RuleV3 { ctx with changeModes := changeModes } inputs.toCandidate m ↔
      RuleV3 ctx inputs.toCandidate m := by
    unfold RuleV3
    dsimp only
    rw [h]
  by_cases hv3 : RuleV3 ctx inputs.toCandidate m
  · unfold balanceInMode
    rw [ite_eq_right (not_not_intro hv3), ite_eq_right (not_not_intro (hiff.mpr hv3))]
    rfl
  · rw [balanceInMode_of_not_ruleV3 _ _ hv3, balanceInMode_of_not_ruleV3 _ _ (mt hiff.mp hv3)]

/-! ## The arguments -/

/-- The decoder of an amount. The JSON form is the number of zatoshis. An amount above `MAX_MONEY`
is an error. -/
def zatoshis : Decoder Zatoshis :=
  checked nat Zatoshis.ofNat? fun n =>
    s!"the amount {n} exceeds MAX_MONEY, which is {MAX_MONEY}"

/-- The decoder of the spend counts and the input totals of a candidate. -/
def balanceInputs : Decoder BalanceInputs :=
  object do
    return {
      counts := ← field "counts" (function inputClassDomain nat)
      totals := ← field "totals" (function inputClassDomain zatoshis) }

/-- The arguments of one call of `balanceInMode`. -/
structure BalanceCall where
  /-- The context of the rules: the argument `ctx`. -/
  context : RuleContext
  /-- The change mode: the argument `m`. -/
  changeMode : ChangeMode
  /-- The spend counts and the input totals of the candidate: the argument `inputs`. -/
  inputs : BalanceInputs
  /-- The result of the fee rule: the argument `fee?`. -/
  fee : Option Zatoshis
  /-- The auxiliary fee: the argument `aux?`. -/
  auxiliaryFee : Option Zatoshis

/-- The result of `balanceInMode` for the arguments `call`. -/
def BalanceCall.result (call : BalanceCall) : Except ModeError TransactionBalance :=
  balanceInMode call.context call.changeMode call.inputs call.fee call.auxiliaryFee

/-- The decoder of the arguments of `balanceInMode`. The key `listedChangeModes` holds the change
modes that the change strategy lists for the source summary of the candidate of the inputs.

The mode fee of the context is the constant function 0. By the theorem
`balanceInMode_eq_of_modeFee`, the result of `balanceInMode` is the same for every other mode fee.
The function `changeModes` of the context is the constant function with the list
`listedChangeModes`. By the theorem `balanceInMode_eq_of_changeModes`, the result is the same for
every other function that has this list for the source summary of the candidate of the inputs. -/
def balanceCall : Decoder BalanceCall :=
  object do
    let listed ← field "listedChangeModes" (list changeMode)
    return {
      context := ← field "context" (ruleContext (fun _ _ => 0) fun _ => listed)
      changeMode := ← field "changeMode" changeMode
      inputs := ← field "inputs" balanceInputs
      fee := ← field "fee" (option zatoshis)
      auxiliaryFee := ← field "auxiliaryFee" (option zatoshis) }

/-! ## The result -/

/-- The JSON form of an amount: the number of zatoshis. The argument `z` is the amount. -/
def encodeZatoshis (z : Zatoshis) : Json := z.val

/-- The JSON form of an error of `balanceInMode`. The argument is the error. -/
def encodeModeError : ModeError → Json
  | .changeModeNotPermitted => .mkObj [("type", "changeModeNotPermitted")]
  | .feeUnavailable => .mkObj [("type", "feeUnavailable")]
  | .inputTotalOutOfRange => .mkObj [("type", "inputTotalOutOfRange")]
  | .valueTooLow required =>
    .mkObj [("type", "valueTooLow"), ("required", (required.map encodeZatoshis).getD .null)]
  | .closedPoolDeposit valuePool =>
    .mkObj [("type", "closedPoolDeposit"), ("valuePool", encodePool valuePool)]
  | .changeBelowThreshold surplus =>
    .mkObj [("type", "changeBelowThreshold"), ("surplus", encodeZatoshis surplus)]

/-- The decoder of an error of `balanceInMode`. -/
def modeError : Decoder ModeError :=
  variant
    [("changeModeNotPermitted", return .changeModeNotPermitted),
      ("feeUnavailable", return .feeUnavailable),
      ("inputTotalOutOfRange", return .inputTotalOutOfRange),
      ("valueTooLow", return .valueTooLow (← field "required" (option zatoshis))),
      ("closedPoolDeposit", return .closedPoolDeposit (← field "valuePool" pool)),
      ("changeBelowThreshold", return .changeBelowThreshold (← field "surplus" zatoshis))]

/-- The JSON form of a balance. The argument `b` is the balance. -/
def encodeTransactionBalance (b : TransactionBalance) : Json :=
  .mkObj
    [("changeValues", .arr (b.changeValues.map encodeZatoshis).toArray),
      ("feePaid", encodeZatoshis b.feePaid)]

/-- The decoder of a balance. -/
def transactionBalance : Decoder TransactionBalance :=
  object do
    return {
      changeValues := ← field "changeValues" (list zatoshis)
      feePaid := ← field "feePaid" zatoshis }

/-- The JSON form of a result of `balanceInMode`: an object with the key `ok` or the key `error`.
The argument is the result. -/
def encodeBalanceResult : Except ModeError TransactionBalance → Json
  | .ok b => .mkObj [("ok", encodeTransactionBalance b)]
  | .error e => .mkObj [("error", encodeModeError e)]

/-- The decoder of a result of `balanceInMode`. An object with both keys, or with neither, is an
error. -/
def balanceResult : Decoder (Except ModeError TransactionBalance) :=
  object do
    match ← optionalField "ok" transactionBalance with
    | some b => return .ok b
    | none =>
      match ← optionalField "error" modeError with
      | some e => return .error e
      | none =>
        throw { place := ← read, problem := .wrongType "an object with the key ok or error" }

/-- The entry point `balanceInMode`. -/
def balanceEntryPoint : EntryPoint :=
  .ofFunction "balanceInMode" balanceCall BalanceCall.result encodeBalanceResult balanceResult

end SelectionCases
