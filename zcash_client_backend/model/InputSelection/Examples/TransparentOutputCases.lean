import InputSelection.TransparentOutputs
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the transparent outputs of a transaction

A proposal with two transparent payments and transparent change, with its transparent outputs, and
the theorems about them instantiated; and a candidate with a coinbase input, whose layout has no
transparent output, with a request for which the premise of the theorem does not hold; the theorem
about a proposal that spends a coinbase output, instantiated; and the theorems about the change of a
proposal with each policy for transparent change, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.TransparentOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodOne requestSearch payIronwood notesOf note zat)
open InputSelection.Examples.TransparentFixtures
  (p2pkhCoinbase p2pkhMode v7Layout oneInput twoTransparentPayments classSources output)
open InputSelection.Examples.NoChangeFixtures (noChangeSearch)
open InputSelection.Examples.RequestFixtures (generalIronwood oneIronwood)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)

/-! ## The transparent outputs of a proposal -/

/-- The fixed context `noChangeSearch` with the policy dust threshold 1,000 and the lists of a
change strategy with the policy `transparentChangeAllowed`. The request has two transparent payments
of 25,000, and the account can receive shielded change in no value pool. With the policy
`shieldChange`, a transaction would have no transparent change. -/
def paymentsSearch : SearchContext :=
  (noChangeSearch .reject 1_000).withStrategy (strategyWith .transparentChangeAllowed)

/-- The proposal with the Ironwood note of 60,000 and one P2PKH change output of 5,000. The
transaction has two logical actions in Ironwood and three transparent output actions, so the fee is
5,000. -/
def paymentsProposal : Proposal :=
  { attempt := generalIronwood
    notes := notesOf [] [] [note 60_000 0]
    changeMode := p2pkhMode
    balance := { changeValues := [zat 5_000], feePaid := zat 5_000 } }

/-- The function for the proposal of a request returns `paymentsProposal`. Its transparent outputs
are the two payments of 25,000 and the change output of 5,000, each with 34 bytes. -/
example :
    paymentsSearch.proposeRequest (oneIronwood 60_000) (fun _ => none) none =
        .ok (.result paymentsProposal) ∧
      paymentsSearch.proposalTransparentOutputs paymentsProposal =
        [⟨25_000, 34⟩, ⟨25_000, 34⟩, ⟨5_000, 34⟩] := by
  decide

/-- Every transparent output of every proposal for `paymentsSearch` is worth at least its relay dust
threshold, by `SearchContext.proposeRequest_transparentOutputs`, for every dust action, all lists
that agree with a view, and every sweep plan. The outputs are those of the layout, by
`SearchContext.map_size_proposalTransparentOutputs`. -/
example {lists : SearchLists} {v : WalletView} (action : DustAction) (sweep? : Option SweepPlan)
    {P : Proposal} (hagree : lists.AgreesWith v paymentsSearch.params)
    (h : (paymentsSearch.withDustAction action).proposeRequest lists (fun _ => none) sweep? =
      .ok (.result P)) :
    let sc := paymentsSearch.withDustAction action
    (∀ o ∈ sc.proposalTransparentOutputs P, relayDustThreshold o.size ≤ o.value) ∧
      (sc.proposalTransparentOutputs P).map TransparentOutput.size =
        (sc.layout.layout (sc.attemptContext P.attempt) P.changeMode
          P.candidate.counts).transparent.outputSizes :=
  ⟨SearchContext.proposeRequest_transparentOutputs
      (sc := paymentsSearch.withDustAction action) hagree h,
    SearchContext.map_size_proposalTransparentOutputs
      (sc := paymentsSearch.withDustAction action) hagree h⟩

/-- A change mode with the size of a transparent change output has transparent change with an output
of that size, by `ChangeMode.transparentOutputSizes_cases`. -/
example (m : ChangeMode) (h : m.transparentOutputSizes = [34]) :
    ∃ o, m = .transparent o ∧ o.size = 34 := by
  rcases m.transparentOutputSizes_cases with hm | ⟨o, ho, hm⟩
  · rw [hm] at h
    nomatch h
  · rw [hm] at h
    exact ⟨o, ho, List.head_eq_of_cons_eq h⟩

/-! ## A candidate with a coinbase input -/

/-- The fixed context `requestSearch`, with one payment of 40,000 in Ironwood, whose spend policy
also permits P2PKH coinbase outputs. -/
def coinbaseSearch : SearchContext :=
  { requestSearch with
    transparentSources := classSources [p2pkhCoinbase] }

/-- The layout of a transaction with one P2PKH coinbase input has no transparent output, by
`SearchContext.outputSizes_eq_nil_of_coinbase`, for every change strategy whose policy is not
`requireTransparentChange`, both kinds of attempt and every change mode for which rule V3 holds.
With that policy, the class is no source class of the request, by
`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`. -/
example (s : ChangeStrategy) (hp : s.policy ≠ .requireTransparentChange) (k : AttemptKind)
    (m : ChangeMode)
    (hv3 : RuleV3 ((coinbaseSearch.withStrategy s).ruleContext k) (oneInput p2pkhCoinbase 60_000)
      m) :
    (v7Layout.layout ((coinbaseSearch.withStrategy s).ruleContext k) m
      (oneInput p2pkhCoinbase 60_000).counts).transparent.outputSizes = [] :=
  SearchContext.outputSizes_eq_nil_of_coinbase (t := p2pkhCoinbase) rfl
    ((SearchContext.isSourceClass_eq_true_iff _ _).mpr ⟨rfl, fun _ => ⟨rfl, decide_eq_false hp⟩⟩)
    (by decide) hv3 v7Layout

/-- With the policy `requireTransparentChange`, the class of P2PKH coinbase outputs is no source
class of the request, although the spend policy permits it. -/
example (s : ChangeStrategy) (hp : s.policy = .requireTransparentChange) :
    coinbaseSearch.isSourceClass p2pkhCoinbase = true ∧
      (coinbaseSearch.withStrategy s).isSourceClass p2pkhCoinbase = false :=
  ⟨by decide, SearchContext.isSourceClass_eq_false_of_requireTransparentChange _ hp rfl⟩

/-- Rule V3 holds for such a candidate with change in Ironwood, for a change strategy with the
policy `transparentChangeAllowed`, so the example before is not empty. -/
example :
    RuleV3 ((coinbaseSearch.withStrategy
        (strategyWith .transparentChangeAllowed)).ruleContext .general)
      (oneInput p2pkhCoinbase 60_000) ironwoodOne := by
  decide

/-- The premise about the source class is necessary. With two transparent payments, the class of
P2PKH coinbase outputs is no source class of the request. Rule V3 still holds for the candidate with
one such input and change in Ironwood, and the layout has the outputs of the two payments. -/
example :
    let sc := { coinbaseSearch with payouts := twoTransparentPayments }
    let ctx := (sc.withStrategy (strategyWith .shieldChange)).ruleContext .general
    let c := oneInput p2pkhCoinbase 60_000
    sc.isSourceClass p2pkhCoinbase = false ∧ RuleV3 ctx c ironwoodOne ∧
      (v7Layout.layout ctx ironwoodOne c.counts).transparent.outputSizes = [34, 34] := by
  decide

/-- A proposal with an output that the wallet has as a coinbase output has no transparent output, by
`SearchContext.proposeRequest_outputSizes_of_coinbase` and
`SearchContext.map_size_proposalTransparentOutputs`. The example holds for every request, every
change strategy and every sweep. -/
example {sc : SearchContext} {s : ChangeStrategy} {lists : SearchLists} {v : WalletView}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    (ho : output p2pkhCoinbase 60_000 1 ∈ P.attempt.outputs) :
    (sc.withStrategy s).proposalTransparentOutputs P = [] :=
  List.map_eq_nil_iff.mp ((SearchContext.map_size_proposalTransparentOutputs hagree h).trans
    (SearchContext.proposeRequest_outputSizes_of_coinbase hagree h ho rfl))

/-! ## The policy for transparent change -/

/-- With the policy `shieldChange`, the transparent outputs of a proposal are those that the request
fixes, by `SearchContext.proposeRequest_transparentOutputSizes_of_shieldChange`. The example holds
for every request and every sweep. -/
example {sc : SearchContext} {s : ChangeStrategy} {lists : SearchLists} {v : WalletView}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} {P : Proposal} (hp : s.policy = .shieldChange)
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    sc.proposalTransparentOutputs P = sc.payouts.transparentOutputs := by
  unfold SearchContext.proposalTransparentOutputs
  rw [SearchContext.proposeRequest_transparentOutputSizes_of_shieldChange hagree h hp]
  exact List.append_nil _

/-- With the policy `requireTransparentChange`, no proposal has shielded change. With the policy
`transparentChangeAllowed`, a proposal with P2PKH change is one for which the change strategy has no
shielded change. The theorems are
`SearchContext.proposeRequest_changePool_of_requireTransparentChange` and
`SearchContext.proposeRequest_shieldedChange_of_transparentChangeAllowed`. The example holds for
every request and every sweep. -/
example {sc : SearchContext} {s : ChangeStrategy} {lists : SearchLists} {v : WalletView}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    (s.policy = .requireTransparentChange → changePool P.changeMode.destination = none) ∧
      (s.policy = .transparentChangeAllowed → P.changeMode = p2pkhMode →
        s.shieldedChange sc.closures sc.canReceiveChange P.attempt.kind
          P.candidate.sourceSummary = []) :=
  ⟨SearchContext.proposeRequest_changePool_of_requireTransparentChange hagree h, fun hp ht =>
    SearchContext.proposeRequest_shieldedChange_of_transparentChangeAllowed hagree h hp ht⟩

/-- With the policy `requireTransparentChange`, no proposal spends a coinbase output, by
`SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`, for every request and
every sweep. -/
example {sc : SearchContext} {s : ChangeStrategy} {lists : SearchLists} {v : WalletView}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} {P : Proposal} (hp : s.policy = .requireTransparentChange)
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    output p2pkhCoinbase 60_000 1 ∉ P.attempt.outputs := fun ho => nomatch
  SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange hagree h hp _ ho

/-- With the policy `requireTransparentChange` and without a change memo, the list of every attempt
without a post-quantum output has the P2PKH change output of the account, by
`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`. The example holds for every
request, also when its spend policy permits coinbase outputs. -/
example (sc : SearchContext) (hmemo : sc.settings.hasMemo = false) (lists : SearchLists)
    (a : Attempt) (hpq : a.sourceSummary.postQuantum = false)
    (ha : a ∈ (sc.withStrategy (strategyWith .requireTransparentChange)).attempts lists) :
    p2pkhMode ∈ (sc.withStrategy (strategyWith .requireTransparentChange)).listedModes a.kind
      a.sourceSummary :=
  SearchContext.transparent_mem_listedModes_of_requireTransparentChange rfl hmemo ha
    (ChangeStrategy.transparentChange?_of_not_postQuantum hpq)

end InputSelection.Examples.TransparentOutputCases
