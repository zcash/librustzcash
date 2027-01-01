import InputSelection.AllFundsEverythingFacts
import InputSelection.AllFundsMaxSpendable
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.PoolSetFixtures

/-!
# Examples for a request for everything

The reports of storage, with two lists of outputs that a count, a total value and a greatest value
do not tell apart; the function for a request for everything with a proposal, with each reason, with
notes of a value pool that is not usable, with a failed test of the range and with an error of the
fee rule, some beside the function for the inputs that one transaction can spend; and the theorems
on the outcomes, instantiated. The root module `InputSelection` and the model modules import no
example module. `lake build` checks every example module. -/

namespace InputSelection.Examples.EverythingCases

open InputSelection
open InputSelection.Examples.PoolSetFixtures (notOrchard)
open InputSelection.Examples.Fixtures (allPools countsOf notesOf note zat)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.AllFundsFailureFixtures

/-! ## The reports of storage -/

/-- Outputs of 3,000, 1,500 and 500, and outputs of 3,000, 1,000 and 1,000. The count, the total
value and the greatest value of the two lists are equal. With the floor 1,000, two outputs worth
4,500 together are worth more than the floor in the first list, and one output worth 3,000 in the
second. The report for a class that the transaction excludes has these numbers. -/
example :
    UnqualifiedInputs.ofValues [3_000, 1_500, 500] =
        { count := 3, total := 5_000, greatest := 3_000 } ∧
      UnqualifiedInputs.ofValues [3_000, 1_000, 1_000] = .ofValues [3_000, 1_500, 500] ∧
      ExcludedOutputs.ofValues 1_000 [3_000, 1_500, 500] = { count := 2, total := 4_500 } ∧
      ExcludedOutputs.ofValues 1_000 [3_000, 1_000, 1_000] = { count := 1, total := 3_000 } := by
  decide

/-- An input worth more than the floor stands in the way of the request in both kinds of report, by
`UnqualifiedInputs.lt_greatest_ofValues_iff` and `ExcludedOutputs.count_ofValues_pos_iff`. -/
example (floor : Nat) (values : List Nat) :
    floor < (UnqualifiedInputs.ofValues values).greatest ↔
      0 < (ExcludedOutputs.ofValues floor values).count :=
  (UnqualifiedInputs.lt_greatest_ofValues_iff floor values).trans
    (ExcludedOutputs.count_ofValues_pos_iff floor values).symm

/-! ## A proposal, or a missing value -/

/-- A send-max of the five notes. They fit one transaction, and the proposal has all five, most
valuable first. With at most three actions in the Ironwood bundle, the request for everything has no
proposal, and the reason is that limit. The function for the inputs that one transaction can spend
returns a proposal with the three most valuable notes. -/
example :
    let spends := fun notes => allFundsProposal (notesOf [] [] notes) [] (.noChangeOutput none) []
    sendMaxNotes.everything noReports fiveNotes =
        .ok (.result (spends [note 9_000 1, note 8_000 3, note 7_000 4, note 5_000 0, note 4_000 2]
          (zat 5_000))) ∧
      sendMaxThree.everything noReports threeOfFiveNotes =
        .ok (.failure (some (.limitExceeded (.bundle .ironwood)))) ∧
      sendMaxThree.maxSpendable threeOfFiveNotes =
        .ok (.result (spends [note 9_000 1, note 8_000 3, note 7_000 4] (zat 3_000))) := by
  decide

/-- The missing value has the ZIP 233 amount, as for the inputs that one transaction can spend. One
output of 1,100 would have to cover the ZIP 233 amount 500 and the fixed fee 1,000. The residual is
-400, and 401 are missing. -/
example :
    sendMaxZip233.everything noReports
        ((viewOf [output p2pkh 1_100 0]).searchLists sendMaxZip233.params) =
      .ok (.failure (some (.valueMissing 401))) := by
  decide

/-- A shielding of two outputs of 600 with the byte budget for one. The reason is the byte budget.
The function for the inputs that one transaction can spend returns the missing value 500 of one
output.
-/
example :
    let lists :=
      (viewOf [output p2pkh 600 0, output p2pkh 600 1]).searchLists shieldRoomForOne.params
    shieldRoomForOne.everything noReports lists =
        .ok (.failure (some (.limitExceeded .transparentInputBytes))) ∧
      shieldRoomForOne.maxSpendable lists = .ok (.failure (some (.valueMissing 500))) := by
  decide

/-! ## The bound of the request and the limits -/

/-- One output with an input of 151 bytes and the byte budget 150. The reason is the byte budget.
The list of the class is empty, and the wallet has the number 1 of eligible outputs. -/
example :
    (sendMaxOutputs 150).everything noReports
        ((viewOf [output p2pkh 5_000 0]).searchLists (sendMaxOutputs 150).params) =
      .ok (.failure (some (.limitExceeded .transparentInputBytes))) := by
  decide

/-- The bound of the request comes before the limits. A coinbase shielding with the count 0 of the
caller and one output has the reason `outsidePathBound`, also with the byte budget 150, which its
input of 151 bytes exceeds. With the count 1, the reason is the byte budget. -/
example :
    let outcome := fun limit budget => (shieldCoinbaseWithin limit budget).everything noReports
      ((viewOf [output p2pkhCoinbase 50_000 0]).searchLists
        (shieldCoinbaseWithin limit budget).params)
    outcome 0 200_000 = .ok (.failure (some .outsidePathBound)) ∧
      outcome 0 150 = .ok (.failure (some .outsidePathBound)) ∧
      outcome 1 150 = .ok (.failure (some (.limitExceeded .transparentInputBytes))) := by
  decide

/-- A value pool with the cap 0 and an eligible note. The wallet has the number of eligible notes
from storage, and the reason is the limit of the Sapling bundle. -/
example :
    saplingCapZero.everything noReports oneSaplingNoteLists =
      .ok (.failure (some (.limitExceeded (.bundle .sapling)))) := by
  decide

/-! ## Inputs that do not qualify, and no eligible input -/

/-- No eligible input, with the floor 1,000 of the P2PKH class. Without a reported input, with a
reported input of 900, and with one of exactly 1,000, the reason is that there is no eligible input.
With a reported input of 1,001, the reason is that inputs do not qualify. -/
example :
    let q := { sendMaxOutputs 310 with
      context := { (sendMaxOutputs 310).context with feeRule := fromNU8Rule } }
    let lists := (viewOf []).searchLists q.params
    q.everything noReports lists = .ok (.failure (some .noEligibleInput)) ∧
      q.everything (lockedReport [900]) lists = .ok (.failure (some .noEligibleInput)) ∧
      q.everything (lockedReport [1_000]) lists = .ok (.failure (some .noEligibleInput)) ∧
      q.everything (lockedReport [900, 1_001]) lists =
        .ok (.failure (some (.inputsDoNotQualify
          [(.transparent p2pkh, { count := 2, total := 1_901, greatest := 1_001 })]
          [] [] []))) := by
  decide

/-- Inputs that do not qualify come before the limits. The output of 5,000 exceeds the byte budget
150, and storage reports a locked output of 700. The fee is fixed, so the floor is 0. -/
example :
    (sendMaxOutputs 150).everything (lockedReport [700])
        ((viewOf [output p2pkh 5_000 0]).searchLists (sendMaxOutputs 150).params) =
      .ok (.failure (some (.inputsDoNotQualify
        [(.transparent p2pkh, { count := 1, total := 700, greatest := 700 })] [] [] []))) := by
  decide

/-- A send-max to a P2PKH recipient under a spend policy that permits P2PKH outputs with and without
coinbase status. The transaction has a transparent output, and excludes the coinbase outputs. For
coinbase outputs of 3,000, 1,500 and 500, the reason has two outputs worth 4,500 together. For
outputs of 3,000, 1,000 and 1,000, it has one output of 3,000. For a request that names all
receivers of the account, a reported output of 2,000 at an ephemeral receiver is in a list of its
own. For the inputs that one transaction can spend, the wallet spends the other output. -/
example :
    let q := AllFundsRequest.sendMaxToTransparent
      (allFunds (fun _ => false) [p2pkh, p2pkhCoinbase] fromNU8Rule) p2pkhOutputSize
    let lists := (viewOf [output p2pkh 9_000 0]).searchLists q.params
    let coinbase := fun values => { noReports with
      excluded := fun t => .ofValues 1_000 (if t = p2pkhCoinbase then values else []) }
    q.everything (coinbase [3_000, 1_500, 500]) lists =
        .ok (.failure (some (.inputsDoNotQualify [] []
          [(p2pkhCoinbase, { count := 2, total := 4_500 })] []))) ∧
      q.everything (coinbase [3_000, 1_000, 1_000]) lists =
        .ok (.failure (some (.inputsDoNotQualify [] []
          [(p2pkhCoinbase, { count := 1, total := 3_000 })] []))) ∧
      q.everything { coinbase [3_000] with
          ephemeral := fun t => .ofValues (if t = p2pkhCoinbase then [2_000] else []) } lists =
        .ok (.failure (some (.inputsDoNotQualify []
          [(p2pkhCoinbase, { count := 1, total := 2_000, greatest := 2_000 })]
          [(p2pkhCoinbase, { count := 1, total := 3_000 })] []))) ∧
      q.maxSpendable lists = .ok (.result (allFundsProposal (fun _ => []) [output p2pkh 9_000 0]
        (.noChangeOutput none) [] (zat 2_000))) := by
  decide

/-- Outputs at an ephemeral receiver, for a request that names all receivers of the account: a
send-max to a recipient in Ironwood with the fixed fee 1,000. The wallet has an ordinary P2PKH
output of 9,000, and storage reports a coinbase output of 2,000 at an ephemeral receiver. When the
spend policy permits P2PKH outputs without coinbase status alone, the reported output is in no
permitted class and does not prevent the proposal, which has the residual 8,000. When the spend
policy permits the coinbase outputs too, the reason has the output of 2,000. -/
example :
    let q := fun classes => AllFundsRequest.sendMaxToPool
      (allFunds (fun _ => false) classes (.fixed 1_000)) .ironwood
    let lists := fun classes => (viewOf [output p2pkh 9_000 0]).searchLists (q classes).params
    let reports := { noReports with
      ephemeral := fun t => .ofValues (if t = p2pkhCoinbase then [2_000] else []) }
    let P := allFundsProposal (fun _ => []) [output p2pkh 9_000 0] (.noChangeOutput none) []
      (zat 1_000)
    (q [p2pkh]).everything reports (lists [p2pkh]) = .ok (.result P) ∧
      (q [p2pkh]).residualOf P.candidate = 8_000 ∧
      (q [p2pkh, p2pkhCoinbase]).everything reports (lists [p2pkh, p2pkhCoinbase]) =
        .ok (.failure (some (.inputsDoNotQualify []
          [(p2pkhCoinbase, { count := 1, total := 2_000, greatest := 2_000 })] [] []))) := by
  decide

/-! ## Notes of a value pool that is not usable -/

/-- A send-max of notes to a recipient in Ironwood under the fee rule `rule`, without a transparent
source class. The spend policy permits the value pools of `permitted`, and the usable value pools
are those of `usable`. -/
def sendMaxFrom (permitted usable : PoolSet) (rule : FeeRule) : AllFundsRequest :=
  .sendMaxToPool { allFunds permitted [] rule with usable := usable } .ironwood

/-- Every value pool but Sapling. -/
def notSapling : PoolSet := fun x => decide (x ≠ .sapling)

/-- The reports of storage with notes of the values `values x` in each value pool `x`, in the report
on the value pools that are not usable, and no other reported input. -/
def notUsableReport (values : Pool → List Nat) : EverythingReports :=
  { noReports with notUsable := fun x => .ofValues (values x) }

/-- The reports `notUsableReport` with Orchard notes of the values `values`, and no note in another
value pool. -/
def orchardReport (values : List Nat) : EverythingReports :=
  notUsableReport fun x => if x = .orchard then values else []

/-- The lists of one Ironwood note of 30,000. -/
def oneIronwoodNote : SearchLists := notesByValue (notesOf [] [] [note 30_000 0])

/-- The proposal that spends the Ironwood note of 30,000 with the fee 1,000. -/
def oneIronwoodProposal : Proposal :=
  allFundsProposal (notesOf [] [] [note 30_000 0]) [] (.noChangeOutput none) [] (zat 1_000)

/-- An Orchard note of 50,000 while Orchard is not usable. The fixed fee is 1,000, and the wallet
has an Ironwood note of 30,000. The spend policy permits both value pools. The request for
everything has the reason that inputs do not qualify, with the numbers of the Orchard note. For the
inputs that one transaction can spend, the wallet spends the Ironwood note, with the residual
29,000. For another wallet, which has the Ironwood note alone, storage reports no note, and the
request for everything has that proposal. -/
example :
    let q := sendMaxFrom notSapling notOrchard (.fixed 1_000)
    q.everything (orchardReport [50_000]) oneIronwoodNote =
        .ok (.failure (some (.inputsDoNotQualify [] [] []
          [(.orchard, { count := 1, total := 50_000, greatest := 50_000 })]))) ∧
      q.maxSpendable oneIronwoodNote = .ok (.result oneIronwoodProposal) ∧
      q.residualOf oneIronwoodProposal.candidate = 29_000 ∧
      q.everything noReports oneIronwoodNote = .ok (.result oneIronwoodProposal) := by
  decide

/-- The two functions with lists that also have an entry for Orchard. For the same request and the
same reports, both functions have the same outcomes as with the Ironwood note alone in the lists.
Such lists are no lists of storage for this request, because Orchard is no named value pool. The
example is about the functions alone. -/
example :
    let q := sendMaxFrom notSapling notOrchard (.fixed 1_000)
    let lists := notesByValue (notesOf [] [note 50_000 0] [note 30_000 0])
    q.everything (orchardReport [50_000]) lists =
        q.everything (orchardReport [50_000]) oneIronwoodNote ∧
      q.everything noReports lists = .ok (.result oneIronwoodProposal) ∧
      q.maxSpendable lists = .ok (.result oneIronwoodProposal) := by
  decide

/-- When the spend policy permits Ironwood alone, the request for everything has the proposal with
the residual 29,000, whatever the report on the value pools that are not usable has, by
`AllFundsRequest.everything_congr_reports`. The spend policy permits no value pool that is not
usable, so the fourth list of the reason is empty for every such report. -/
example (notUsable : Pool → UnqualifiedInputs) :
    (sendMaxFrom (.single .ironwood) notOrchard (.fixed 1_000)).everything
      { noReports with notUsable := notUsable } oneIronwoodNote =
        .ok (.result oneIronwoodProposal) :=
  (AllFundsRequest.everything_congr_reports (reports' := noReports) rfl rfl rfl rfl _).trans
    (by decide)

/-- The floor of the class. Under the standard ZIP 317 rule from NU8 with the marginal fee 1,000,
the floor of the notes of Orchard is 1,000. A greatest value of exactly 1,000 does not prevent the
proposal, which pays the fee 2,000. With a note of 1,001 beside a note of 400, the reason has the
count and the total value of both. -/
example :
    let q := sendMaxFrom notSapling notOrchard fromNU8Rule
    q.context.layout.classFloor q.context.feeRule (.notes .orchard) = 1_000 ∧
      q.everything (orchardReport [1_000, 400]) oneIronwoodNote =
        .ok (.result (allFundsProposal (notesOf [] [] [note 30_000 0]) [] (.noChangeOutput none) []
          (zat 2_000))) ∧
      q.everything (orchardReport [1_001, 400]) oneIronwoodNote =
        .ok (.failure (some (.inputsDoNotQualify [] [] []
          [(.orchard, { count := 2, total := 1_401, greatest := 1_001 })]))) := by
  decide

/-- Two value pools that are not usable, in the pool order. The spend policy permits every value
pool, and Ironwood alone is usable. The report has numbers for Ironwood too, and the reason does not
have them. -/
example :
    (sendMaxFrom allPools (.single .ironwood) (.fixed 1_000)).everything
        (notUsableReport (fun
          | .sapling => [7_000, 2_000]
          | .orchard => [50_000]
          | .ironwood => [9])) oneIronwoodNote =
      .ok (.failure (some (.inputsDoNotQualify [] [] []
        [(.sapling, { count := 2, total := 9_000, greatest := 7_000 }),
          (.orchard, { count := 1, total := 50_000, greatest := 50_000 })]))) := by
  decide

/-- Two reports with an input worth more than its floor. Storage also reports a locked Ironwood note
of 4,000. There is one reason, with the locked note in its first list and the Orchard note in its
fourth list. -/
example :
    (sendMaxFrom notSapling notOrchard (.fixed 1_000)).everything
        { orchardReport [50_000] with
          unqualified := fun k => .ofValues (if k = .notes .ironwood then [4_000] else []) }
        oneIronwoodNote =
      .ok (.failure (some (.inputsDoNotQualify
        [(.notes .ironwood, { count := 1, total := 4_000, greatest := 4_000 })] [] []
        [(.orchard, { count := 1, total := 50_000, greatest := 50_000 })]))) := by
  decide

/-- A request with a spend policy that permits Orchard alone, while Orchard is not usable. The
request meets its preconditions, names no input class and passes the test of the range. With a
reported Orchard note of 50,000, the reason is that inputs do not qualify. Without a reported note,
it is that there is no eligible input. For the inputs that one transaction can spend, it is that
there is no eligible input in both cases, because the wallet does not read the report. -/
example :
    let q := sendMaxFrom (.single .orchard) notOrchard (.fixed 1_000)
    let lists := notesByValue (notesOf [] [] [])
    q.MeetsPreconditions ∧ q.classes = [] ∧ q.passesRange lists = true ∧
      q.everything (orchardReport [50_000]) lists =
        .ok (.failure (some (.inputsDoNotQualify [] [] []
          [(.orchard, { count := 1, total := 50_000, greatest := 50_000 })]))) ∧
      q.everything noReports lists = .ok (.failure (some .noEligibleInput)) ∧
      q.maxSpendable lists = .ok (.failure (some .noEligibleInput)) := by
  decide

/-! ## The errors -/

/-- The test of the range comes first, also before a reported input and a broken limit. The outputs
of `MAX_MONEY - 1`, `MAX_MONEY - 2` and 1 fail it, because their total value is absent. No wallet
has such outputs. -/
example :
    let q := sendMaxOutputs 150
    let lists := (viewOf [output p2pkh (MAX_MONEY - 1) 0, output p2pkh (MAX_MONEY - 2) 1,
      output p2pkh 1 2]).searchLists q.params
    q.eligibleTotal? lists (.transparent p2pkh) = none ∧
      q.everything (lockedReport [700]) lists = .error .inputsOutOfRange := by
  decide

/-- An error of the fee rule. One output of the second class has six logical actions with the
payments, and the fee exceeds `MAX_MONEY`. The wallet calls the fee rule after the tests of the
bound and of the limits: with both outputs, the reason is the byte budget. -/
example :
    fourPayments.everything noReports
        ((viewOf [output otherLegacy 900_000_000_000_000 1]).searchLists fourPayments.params) =
        .ok (.error .feeUnavailable) ∧
      fourPayments.everything noReports feeErrorLists =
        .ok (.failure (some (.limitExceeded .transparentInputBytes))) := by
  decide

/-! ## The theorems on the outcomes -/

/-- The function returns the reason that there is no eligible input exactly when every input
qualifies and no input class has an eligible input, by
`AllFundsRequest.everything_eq_failure_iff`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) (v : WalletView)
    (ha : q.Assumptions lists v) :
    q.everything reports lists = .ok (.failure (some .noEligibleInput)) ↔
      q.EveryInputQualifies reports ∧ ∀ k, q.eligibleCounts lists k = 0 :=
  (AllFundsRequest.everything_eq_failure_iff ha _).trans
    ⟨fun | .noEligibleInput hinputs hzero => ⟨hinputs, hzero⟩, fun h => .noEligibleInput h.1 h.2⟩

/-- An eligible note of a named value pool is in the proposal, by
`AllFundsRequest.everything_isAnswer`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) (v : WalletView)
    (ha : q.Assumptions lists v) (P : Proposal)
    (h : q.everything reports lists = .ok (.result P)) (x : Pool) (n : Note)
    (hx : q.namedPool x = true) (hn : n ∈ (v x).eligibleFor q.locks q.params.floor) :
    n ∈ P.notes x :=
  (AllFundsRequest.everything_isAnswer ha h).2.2.2.1 x n hx hn

/-- There is a proposal when every input qualifies, there is an eligible input, and the candidate of
all eligible inputs is admissible, by `AllFundsRequest.exists_everything_eq_result_iff`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) (v : WalletView)
    (ha : q.Assumptions lists v) (hinputs : q.EveryInputQualifies reports) (k : InputClass)
    (hk : 0 < q.eligibleCounts lists k) (r : Nat)
    (hadm : q.AdmissibleAt (q.candidateOf lists (q.eligibleCounts lists)) r) :
    ∃ P, q.everything reports lists = .ok (.result P) :=
  (AllFundsRequest.exists_everything_eq_result_iff ha).mpr ⟨hinputs, ⟨k, hk⟩, r, hadm⟩

/-- With a proposal, each value pool of the request that is not usable has only reported notes worth
at most the floor of their class, by `AllFundsRequest.everything_isAnswer` and
`AllFundsRequest.notUsableNotes_eq_nil_iff`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) (v : WalletView)
    (ha : q.Assumptions lists v) (P : Proposal)
    (h : q.everything reports lists = .ok (.result P)) (x : Pool)
    (hrequest : q.context.requestPools x = true) (husable : q.context.usable x = false) :
    (reports.notUsable x).greatest ≤
      q.context.layout.classFloor q.context.feeRule (.notes x) :=
  (q.notUsableNotes_eq_nil_iff reports).mp (AllFundsRequest.everything_isAnswer ha h).1.2.2.2 x
    hrequest husable

/-- A shielding permits no value pool as a source, so no value pool is in the list of
`AllFundsRequest.notUsableNotes`, whatever storage reports, by
`AllFundsRequest.notUsableNotes_eq_nil_iff`. -/
example (sc : SearchContext) (x : Pool) (threshold : Nat) (reports : EverythingReports) :
    (AllFundsRequest.shielding sc x threshold).notUsableNotes reports = [] :=
  (AllFundsRequest.notUsableNotes_eq_nil_iff _ _).mpr fun _ h =>
    nomatch ((SearchContext.requestPools_eq_true_iff ..).mp h).2

/-- When the mode fee for all eligible inputs is at most `MAX_MONEY`, the function returns a
proposal or one reason, and no error, by `AllFundsRequest.everything_cases`. -/
example (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) (v : WalletView)
    (ha : q.Assumptions lists v) (hfee : q.modeFee (q.eligibleCounts lists) ≤ MAX_MONEY) :
    (∃ P, q.everything reports lists = .ok (.result P)) ∨
      ∃ reason, q.everything reports lists = .ok (.failure (some reason)) := by
  rcases AllFundsRequest.everything_cases ha with h | h | ⟨_, hlt⟩
  · exact Or.inl h
  · exact Or.inr h
  · exact absurd hfee (Nat.not_le_of_lt hlt)

/-- Within the limits, the input total of a named class is the total value that the wallet has for
the test of the range, by `AllFundsRequest.totals_candidateOf_eligibleCounts`. -/
example (q : AllFundsRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true) (k : InputClass)
    (hk : k ∈ q.classes) :
    q.eligibleTotal? lists k = some ((q.candidateOf lists (q.eligibleCounts lists)).totals k) :=
  AllFundsRequest.totals_candidateOf_eligibleCounts ha hwithin k hk

/-- The function for the inputs that one transaction can spend never returns the reason that inputs
do not qualify, whatever the request, the lists and the numbers, by
`AllFundsRequest.maxSpendable_ne_inputsDoNotQualify`. -/
example (q : AllFundsRequest) (lists : SearchLists)
    (unqualified : List (InputClass × UnqualifiedInputs))
    (ephemeral : List (TransparentClass × UnqualifiedInputs))
    (excluded : List (TransparentClass × ExcludedOutputs))
    (notUsable : List (Pool × UnqualifiedInputs)) :
    q.maxSpendable lists ≠
      .ok (.failure (some (.inputsDoNotQualify unqualified ephemeral excluded notUsable))) :=
  q.maxSpendable_ne_inputsDoNotQualify lists unqualified ephemeral excluded notUsable

end InputSelection.Examples.EverythingCases
