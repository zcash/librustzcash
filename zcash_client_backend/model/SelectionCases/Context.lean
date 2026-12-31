import InputSelection.RuleContext
import SelectionCases.Modes

/-!
# The JSON form of the context of the rules

This module defines the decoder of the context of rules V0 to V3 without its mode fee and its listed
change modes (`ruleContext`), and the decoders of the types of its parts: closure states, payouts
and the settings of rule V1.

The fields `RuleContext.modeFee` and `RuleContext.changeModes` are functions. The domain of the
first is infinite. The function `balanceInMode` does not use the first, and uses the second at one
source summary alone. So the JSON form of the context has neither field, and a caller of
`ruleContext` gives both functions as arguments.
-/

namespace SelectionCases

open InputSelection

/-- The decoder of a closure state. -/
def closure : Decoder Closure :=
  choice
    [("notClosed", .notClosed), ("firstStage", .firstStage), ("secondStage", .secondStage),
      ("notActive", .notActive)]

/-- The decoder of a transparent output. -/
def transparentOutput : Decoder TransparentOutput :=
  object do
    return { value := ← field "value" nat, size := ← field "size" nat }

/-- The decoder of the payouts of a request. -/
def payouts : Decoder Payouts :=
  object do
    return {
      payments := ← field "payments" (function poolDomain (list nat))
      transparentPayments := ← field "transparentPayments" (list transparentOutput)
      ephemeralOutput := ← field "ephemeralOutput" (option nat)
      zip233Amount := ← field "zip233Amount" nat }

/-- The decoder of a dust action. -/
def dustAction : Decoder DustAction :=
  choice
    [("reject", .reject), ("allowDustChange", .allowDustChange), ("addDustToFee", .addDustToFee)]

/-- The decoder of a dust output policy. The field `transparentDustThreshold` has a default value in
Lean. The decoder requires the field. -/
def dustOutputPolicy : Decoder DustOutputPolicy :=
  object do
    return {
      action := ← field "action" dustAction
      dustThreshold := ← field "dustThreshold" nat
      transparentDustThreshold :=
        ← field "transparentDustThreshold" (function transparentClassDomain nat) }

/-- The decoder of the way in which the wallet divides an amount among the outputs of a split. -/
def splitDivision : Decoder SplitDivision :=
  choice [("equalParts", .equalParts), ("allToFirst", .allToFirst)]

/-- The decoder of the settings of rule V1. -/
def changeSettings : Decoder ChangeSettings :=
  object do
    return {
      dustPolicy := ← field "dustPolicy" dustOutputPolicy
      maxSurplusToFee := ← field "maxSurplusToFee" nat
      splitDivision := ← field "splitDivision" splitDivision
      hasMemo := ← field "hasMemo" bool }

/-- The decoder of the context of the rules without its mode fee and its listed change modes. The
argument `modeFee` is the mode fee of the result, and `changeModes` is the function that gives its
listed change modes. -/
def ruleContext (modeFee : ChangeMode → SpendCounts → Nat)
    (changeModes : SourceSummary → List ChangeMode) : Decoder RuleContext :=
  object do
    return {
      closures := ← field "closures" (function poolDomain closure)
      payouts := ← field "payouts" payouts
      settings := ← field "settings" changeSettings
      usable := ← field "usable" poolSet
      canReceiveChange := ← field "canReceiveChange" poolSet
      modeFee := modeFee
      changeModes := changeModes }

end SelectionCases
