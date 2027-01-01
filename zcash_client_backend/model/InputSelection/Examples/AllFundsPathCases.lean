import InputSelection.AllFundsEverythingFacts
import InputSelection.AllFundsMaxSpendable
import InputSelection.Examples.AllFundsFailureFixtures

/-!
# Examples for the inputs and the paths of an all-funds request

A request with a policy that admits locked inputs, and the preference among two inputs of equal
value when one transaction has room for one; a send-max of a note and a transparent output; a
coinbase shielding from a fixed context with the lists of a change strategy, for each policy for
transparent change; and the first transaction of a send-max to a recipient of ZIP 320, with the
least value of its ephemeral output. Each example has the function for the inputs that one
transaction can spend, and some have the function for a request for everything. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module. -/

namespace InputSelection.Examples.AllFundsPathCases

open InputSelection
open InputSelection.Examples.Fixtures (countsOf notesOf note zat allPools noPayouts)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures (viewWith)
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.AllFundsFailureFixtures

/-- The outpoints of the transparent inputs of the proposal of an outcome, and `none` without a
proposal. -/
def spentOutpoints : Except RequestError (ProposalOutcome AllFundsReason) → Option (List Nat)
  | .ok (.result P) => some (P.attempt.outputs.map SpendableOutput.outpoint)
  | _ => none

/-- The request `q` with the policy `policy` for locked inputs. -/
def withPolicy (q : AllFundsRequest) (policy : LockedInputPolicy) : AllFundsRequest :=
  { q with context := { q.context with policy := policy } }

/-! ## Locked inputs -/

/-- A shielding with an unlocked output of 5,000 and an admitted-locked output of 9,000. An
all-funds request has no attempts: with a policy that admits locked inputs, the list of the class
has the outputs of both lock classes. Here the wallet spends both, because they fit one transaction
and each raises the residual. Without such a policy, it spends the unlocked output alone. A request
for everything then has the locked output in the report of storage, and returns the reason that
inputs do not qualify. -/
example :
    let q := withPolicy (shieldP2pkh .allowDustChange)
    let v := viewWith .ironwood [] [output p2pkh 5_000 0] [output p2pkh 9_000 1]
    spentOutpoints ((q .preferUnlocked).maxSpendable (v.searchLists (q .preferUnlocked).params)) =
        some [1, 0] ∧
      spentOutpoints ((q .preferUnlocked).everything noReports
        (v.searchLists (q .preferUnlocked).params)) = some [1, 0] ∧
      spentOutpoints ((q .exclude).maxSpendable (v.searchLists (q .exclude).params)) = some [0] ∧
      (q .exclude).everything (lockedReport [9_000]) (v.searchLists (q .exclude).params) =
        .ok (.failure (some (.inputsDoNotQualify
          [(.transparent p2pkh, { count := 1, total := 9_000, greatest := 9_000 })]
          [] [] []))) := by
  decide

/-- Two outputs of 5,000 in the two lock classes, with room for one. The list of the class has the
output of the preferred lock class first, and the wallet spends that output. The order of the
outpoints alone would put the locked output first. -/
example :
    let q := withPolicy (sendMaxOutputs 151)
    let v := viewWith .ironwood [] [output p2pkh 5_000 1] [output p2pkh 5_000 0]
    spentOutpoints ((q .preferUnlocked).maxSpendable (v.searchLists (q .preferUnlocked).params)) =
        some [1] ∧
      spentOutpoints ((q .preferLocked).maxSpendable (v.searchLists (q .preferLocked).params)) =
        some [0] := by
  decide

/-! ## Notes and transparent outputs together -/

/-- A send-max of an Ironwood note of 30,000 and a P2PKH output of 3,500 to a recipient in Ironwood.
The mode fee is 3,000: two logical actions of the Ironwood bundle, and one of the transparent input.
The wallet spends both, and the residual is 30,500. The note alone has the residual 28,000. The
note lists are written out, because `decide` does not reduce the function that sorts the notes of a
view. -/
example :
    let q := sendMaxBeside noPayouts allPools [p2pkh]
    let lists := notesAndOutputs q.params (notesOf [] [] [note 30_000 0]) [output p2pkh 3_500 0]
    let both := allFundsProposal (notesOf [] [] [note 30_000 0]) [output p2pkh 3_500 0]
      (.noChangeOutput none) [] (zat 3_000)
    q.maxSpendable lists = .ok (.result both) ∧ q.everything noReports lists = .ok (.result both) ∧
      q.residualOf both.candidate = 30_500 ∧
      q.residualOf (q.candidateOf lists (countsOf 0 0 1)) = 28_000 := by
  decide

/-! ## The policy of a change strategy -/

/-- A coinbase shielding does not depend on the policy for transparent change. The fixed context has
the lists of a change strategy with each policy. The wallet has one P2PKH coinbase output of 30,000,
the count of the caller is 1, the threshold is 1, and the fee is the fixed fee 1,000. With each
policy, the class of the output is a source class of the request, and the payment to Ironwood is
worth 29,000. The fixed context alone, for a payment, does not have that source class with the
policy `requireTransparentChange`. -/
example (policy : TransparentChangePolicy) :
    let sc := (allFunds allPools [p2pkhCoinbase] (.fixed 1_000)).withStrategy (strategyWith policy)
    let q := AllFundsRequest.coinbaseShielding sc .ironwood 1 1
    let lists := (viewOf [output p2pkhCoinbase 30_000 0]).searchLists q.params
    let P := allFundsProposal (fun _ => []) [output p2pkhCoinbase 30_000 0] (.noChangeOutput none)
      [] (zat 1_000)
    sc.isSourceClass p2pkhCoinbase = decide (policy ≠ .requireTransparentChange) ∧
      q.params.sourceClasses p2pkhCoinbase = true ∧ q.MeetsPreconditions ∧
      q.maxSpendable lists = .ok (.result P) ∧ q.everything noReports lists = .ok (.result P) ∧
      q.residualOf P.candidate = 29_000 := by
  cases policy <;> decide

/-- The source classes of an all-funds request are the same for both values of
`SearchContext.requiresTransparentChange` in its fixed context, by
`AllFundsRequest.contextWith_requiresTransparentChange`. -/
example (q : AllFundsRequest) (b : Bool) (t : TransparentClass) :
    { q with context := { q.context with requiresTransparentChange := b } }.params.sourceClasses t =
      q.params.sourceClasses t :=
  congrArg (fun sc => sc.isSourceClass t) (q.contextWith_requiresTransparentChange b 0)

/-! ## A recipient of ZIP 320 -/

/-- The first transaction of a send-max to a P2PKH recipient of ZIP 320. The fee `secondFee` of the
second transaction is a parameter of the request, beside the fixed fee 1,000 of the first. The least
residual is that fee plus the relay dust threshold 54 of the output to the recipient. With the same
fixed fee 1,000 twice, it is 1,054: an output of 2,054 leaves exactly that, and for an output of
2,053, 1 is missing. With the fee 2,000 of the second transaction, it is 2,054, and the least output
that is enough is 3,054. The model does not have the second transaction. -/
example :
    let q := AllFundsRequest.sendMaxZip320 (allFunds (fun _ => false) [p2pkh] (.fixed 1_000))
    let outcome := fun secondFee value (h : 0 < value) => (q secondFee p2pkhOutputSize).maxSpendable
      ((viewOf [output p2pkh value 0 h] (by simp)).searchLists (q secondFee p2pkhOutputSize).params)
    (q 1_000 p2pkhOutputSize).leastResidual = 1_054 ∧
      spentOutpoints (outcome 1_000 2_054 (by decide)) = some [0] ∧
      outcome 1_000 2_053 (by decide) = .ok (.failure (some (.valueMissing 1))) ∧
      (q 2_000 p2pkhOutputSize).leastResidual = 2_054 ∧
      spentOutpoints (outcome 2_000 3_054 (by decide)) = some [0] ∧
      outcome 2_000 3_053 (by decide) = .ok (.failure (some (.valueMissing 1))) := by
  decide

end InputSelection.Examples.AllFundsPathCases
