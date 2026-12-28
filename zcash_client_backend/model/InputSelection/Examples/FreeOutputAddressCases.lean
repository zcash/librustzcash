import InputSelection.ProposalTests
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples of the addresses of free transparent inputs

An uneconomic output at another address that takes the last place of the list of its class, so that
the wallet does not find a free input; two lists of outputs with and without the same addresses; and
the theorems on the addresses, the kind and the size of the free transparent inputs of a payment,
instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so the proof
on a view is `decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.FreeOutputAddressCases

open InputSelection
open InputSelection.Examples.Fixtures (zat ironwoodOne unlockedAlone)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase otherLegacy output)
open InputSelection.Examples.OutputPaymentFixtures
  (ironwoodPayoutOf viewWith withSizes listsFor proposalFor)
open InputSelection.Examples.FreeOutputFixtures (gracePayment toShielded proposalWithFee)

/-- An output at another address that takes the last place of a list, with 5 grace actions. The
P2PKH output of 40,000 pays, and the output of 500 is at its address. The output of 600 is at
another address. The byte budget 302 gives the class the cap 2, for inputs of 151 bytes, and the
list of the class holds the outputs of 40,000 and 600. The output of 500 is not in the list, so the
wallet adds no free input, although the outputs of 40,000 and 500 fit in the budget at the same fee.
With the budget 453, the cap is 3, and the wallet adds the output of 500. -/
example :
    let sc := fun budget =>
      withSizes (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5) budget 320_000
    let v := viewWith .ironwood []
      [output p2pkh 40_000 0, output p2pkh 600 1 (number := 1), output p2pkh 500 2]
    (listsFor (sc 302) toShielded v).outputs unlockedAlone p2pkh =
        [output p2pkh 40_000 0, output p2pkh 600 1 (number := 1)] ∧
      proposalFor (sc 302) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0] [] ironwoodOne (zat 15_000)
          (zat 5_000))) ∧
      proposalFor (sc 453) toShielded v =
        .ok (.result (proposalWithFee [output p2pkh 40_000 0, output p2pkh 500 2] [] ironwoodOne
          (zat 15_500) (zat 5_000))) := by
  decide +kernel

/-- Lists with the same addresses. A P2PKH output has the address of a P2PKH coinbase output with
the same number. A P2PKH output with another number, and an output of the other legacy class, are at
other addresses. -/
example :
    SpendableOutput.SameAddresses [output p2pkh 40_000 0]
        [output p2pkh 40_000 0, output p2pkh 500 1, output p2pkhCoinbase 400 2] ∧
      ¬ SpendableOutput.SameAddresses [output p2pkh 40_000 0]
        [output p2pkh 40_000 0, output p2pkh 500 1 (number := 1)] ∧
      ¬ SpendableOutput.SameAddresses [output p2pkh 40_000 0]
        [output p2pkh 40_000 0, output otherLegacy 500 1] := by
  decide

/-- The addresses of a payment. For every proposal of a request, with all payouts and every change
mode, some result `R` of the search has these properties. Each transparent input of the proposal is
at the address of a transparent input of `R`. When `R` has no transparent input, the proposal has
none. The proposal spends a post-quantum output exactly when `R` does. The statement is by
`SearchContext.proposeRequest_sameAddresses` and the theorems on `SpendableOutput.SameAddresses`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {P : Proposal}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} (hagree : lists.AgreesWith v sc.params)
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    ∃ R, sc.runRequestReport lists = .ok (.result R) ∧
      (∀ o ∈ P.attempt.outputs, o.address ∈ R.attempt.outputs.map SpendableOutput.address) ∧
      (R.attempt.outputs = [] → P.attempt.outputs = []) ∧
      P.attempt.sourceSummary.postQuantum = R.attempt.sourceSummary.postQuantum := by
  obtain ⟨R, hR, hsame⟩ := SearchContext.proposeRequest_sameAddresses hagree h
  exact ⟨R, hR, hsame.1, hsame.eq_nil_iff.mpr, hsame.any_isPostQuantum⟩

/-- The free transparent inputs of a payment. For every proposal of a request, some result `R` of
the search has these properties. When the proposal has a free transparent input, the attempt of `R`
has the kind `general`, and a transparent input of `R` has the address, the kind and the size of the
free one. When the proposal spends a coinbase output and `R` spends none, a free coinbase input is
at the address of an input of `R` that is no coinbase output. The statement is by
`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`,
`SearchContext.exists_classSize_eq_of_mem_furtherOutputs` and
`SearchContext.exists_not_coinbase_of_first_coinbase`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {P : Proposal}
    {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
    {sweep? : Option SweepPlan} (hagree : lists.AgreesWith v sc.params)
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    ∃ R, sc.runRequestReport lists = .ok (.result R) ∧
      (∀ o ∈ P.furtherOutputs R.attempt, R.attempt.kind = .general ∧ ∃ p ∈ R.attempt.outputs,
        o.address = p.address ∧ o.cls.kind = p.cls.kind ∧
          sc.layout.classSize o.cls = sc.layout.classSize p.cls) ∧
      (R.attempt.sourceSummary.coinbase = false → P.attempt.sourceSummary.coinbase = true →
        ∃ o ∈ P.furtherOutputs R.attempt, o.coinbase = true ∧
          ∃ p ∈ R.attempt.outputs, o.address = p.address ∧ p.coinbase = false) := by
  obtain ⟨R, _, hR, ha, _, houtputs⟩ := SearchContext.proposeRequest_tested hagree h
  exact ⟨R, hR, fun o ho =>
    ⟨SearchContext.kind_eq_general_of_furtherOutputs_ne_nil houtputs ha (List.ne_nil_of_mem ho),
      SearchContext.exists_classSize_eq_of_mem_furtherOutputs houtputs ho⟩,
    SearchContext.exists_not_coinbase_of_first_coinbase houtputs⟩

end InputSelection.Examples.FreeOutputAddressCases
