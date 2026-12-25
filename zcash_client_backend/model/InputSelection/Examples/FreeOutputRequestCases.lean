import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples of requests with free transparent inputs

Payments of 20,000 in Ironwood with the ZIP 317 rule with the marginal fee 1,000, each with a view
and the proposal that the wallet returns:

* a free P2PKH output beside a P2PKH output of the result, and a further one that would raise the
  fee;
* a free P2PKH output for a result of the attempt in the value pool of the payments with P2PKH
  change, which changes the kind of the attempt and no fact of the source summary;
* an uneconomic coinbase output, which the wallet adds beside Ironwood change and not beside P2PKH
  change;
* uneconomic post-quantum outputs, of which the wallet adds a coinbase output beside Ironwood
  change, and none beside P2PKH change;
* the theorems about the transparent inputs of a proposal, instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputRequestCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase pqSingle p2pkhMode output)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures (gracePayment pqCoinbase toShielded)

/-- A free input beside a fixed input, with 4 grace actions. The P2PKH output of 30,000 pays, with
Ironwood change. The Ironwood bundle has two logical actions, and one or two P2PKH inputs of 151
bytes have one or two. So the fee is 4,000 with one input and with two, and 5,000 with three. The
wallet adds the output of 500 and not the output of 400, and the change is 6,500. The transparent
output of the result comes first. -/
example :
    proposalFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 4) toShielded
        (viewWith .ironwood []
          [output p2pkh 400 0, output p2pkh 30_000 1, output p2pkh 500 2]) =
      .ok (.result { paymentProposal [output p2pkh 30_000 1, output p2pkh 500 2] [] ironwoodOne
          (zat 6_500) with
        balance := { changeValues := [zat 6_500], feePaid := zat 4_000 } }) := by
  decide +kernel

/-- A free input for a result of the attempt in the value pool of the payments, with 2 grace actions
and an account that can receive P2PKH change alone. The Ironwood note of 30,000 pays, and the
transaction has a P2PKH change output of 7,000 and no transparent input. The logical action of that
output covers one P2PKH input, so the fee stays 3,000, and the wallet adds the output of 500. The
source value pools and the two facts of the source summary stay the same, and the attempt of the
proposal has the kind `general`. With shielded change, the transaction has no transparent input and
no transparent output, the wallet adds no transparent output, and the kind stays `paymentPool`. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 2
    let v := viewWith .ironwood [note 30_000 0] [output p2pkh 500 0]
    let onNote := paymentProposal [] [note 30_000 0] ironwoodOne (zat 8_000)
    proposalFor (withoutShieldedReceiver sc) toP2pkh v =
        .ok (.result { paymentProposal [output p2pkh 500 0] [note 30_000 0] p2pkhMode
            (zat 7_500) with
          balance := { changeValues := [zat 7_500], feePaid := zat 3_000 } }) ∧
      proposalFor sc toShielded v =
        .ok (.result { onNote with
          attempt := { onNote.attempt with kind := .paymentPool }
          balance := { changeValues := [zat 8_000], feePaid := zat 2_000 } }) := by
  decide +kernel

/-- An uneconomic coinbase output of 500, with 12 grace actions. The P2PKH output of 40,000 pays.
With Ironwood change, the wallet adds the coinbase output, and the change is 8,500. With P2PKH
change, the change strategy lists no transparent change output for a transaction that spends a
coinbase output, and the proposal is the unswept proposal, with the change 8,000. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 12
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkhCoinbase 500 1]
    proposalFor sc toShielded v =
        .ok (.result { paymentProposal [output p2pkh 40_000 0, output p2pkhCoinbase 500 1] []
            ironwoodOne (zat 8_500) with
          balance := { changeValues := [zat 8_500], feePaid := zat 12_000 } }) ∧
      proposalFor sc toP2pkh v =
        .ok (.result { paymentProposal [output p2pkh 40_000 0] [] p2pkhMode (zat 8_000) with
          balance := { changeValues := [zat 8_000], feePaid := zat 12_000 } }) := by
  decide +kernel

/-- Uneconomic post-quantum outputs of 500 beside a P2PKH output of 40,000, with 14 grace actions.
The post-quantum input has 7,903 bytes, and with the P2PKH input the transparent inputs have 11
logical actions. So the fee stays 14,000. With Ironwood change, the wallet adds a post-quantum
coinbase output, and the change is 6,500. Both facts of the source summary change. With P2PKH
change, the wallet does not add a post-quantum output that is no coinbase output: the change
strategy then lists a post-quantum change output in place of the P2PKH one. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, pqSingle, pqCoinbase] 14
    let fixed := paymentProposal [output p2pkh 40_000 0] [] p2pkhMode (zat 6_000)
    let free := paymentProposal [output p2pkh 40_000 0, output pqCoinbase 500 1] [] ironwoodOne
      (zat 6_500)
    proposalFor sc toShielded
        (viewWith .ironwood [] [output p2pkh 40_000 0, output pqCoinbase 500 1]) =
        .ok (.result { free with
          balance := { changeValues := [zat 6_500], feePaid := zat 14_000 } }) ∧
      (free.attempt.sourceSummary.coinbase, free.attempt.sourceSummary.postQuantum) =
        (true, true) ∧
      (fixed.attempt.sourceSummary.coinbase, fixed.attempt.sourceSummary.postQuantum) =
        (false, false) ∧
      proposalFor sc toP2pkh
        (viewWith .ironwood [] [output p2pkh 40_000 0, output pqSingle 500 1]) =
        .ok (.result { fixed with
          balance := { changeValues := [zat 6_000], feePaid := zat 14_000 } }) := by
  decide +kernel

/-- With a further post-quantum output that is no coinbase output, the source summary keeps the fact
about coinbase outputs, and the fact about post-quantum outputs holds, by
`Attempt.sourceSummary_withSources_append`. -/
example (a : Attempt) :
    (a.withSources a.sources (a.outputs ++ [output pqSingle 500 1])).sourceSummary =
      { pools := a.sources, coinbase := a.sourceSummary.coinbase, postQuantum := true } := by
  rw [Attempt.sourceSummary_withSources_append, SourceSummary.mk.injEq]
  exact ⟨rfl, Bool.or_false _, Bool.or_true _⟩

/-- The transparent inputs of every proposal of a request have distinct outpoints, and each is in a
source class of the request, by `SearchContext.proposeRequest_transparentInputs`. Two of them can
have one class. The theorem `SearchContext.proposeRequest_isPostQuantum_change` is for every
post-quantum output and every transparent change output. For one output of the class `pqSingle` and
the P2PKH change mode, it says that a proposal that spends the output does not have this change
mode. -/
example {sc : SearchContext} {s : ChangeStrategy} {lists : SearchLists} {v : WalletView}
    {P : Proposal} (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists (fun _ => none) none = .ok (.result P)) :
    ((P.attempt.outputs.map SpendableOutput.outpoint).Nodup ∧
        ∀ o ∈ P.attempt.outputs, (sc.withStrategy s).isSourceClass o.cls = true) ∧
      (output pqSingle 500 1 ∈ P.attempt.outputs → P.changeMode ≠ p2pkhMode) :=
  ⟨(SearchContext.proposeRequest_transparentInputs hagree h).2, fun ho hm =>
    absurd (SearchContext.proposeRequest_isPostQuantum_change hagree h ho rfl hm) (by decide)⟩

/-- A proposal with free inputs that has the notes of the result and is not the unswept proposal has
more transparent outputs than the result, by `SearchContext.addFreeInputs_eq_or_lt`. -/
example (sc : SearchContext) (lists : SearchLists) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance)
    (hnotes : (sc.addFreeInputs lists none a notes m b).notes = notes)
    (hne : sc.addFreeInputs lists none a notes m b ≠
      { attempt := a, notes := notes, changeMode := m, balance := b }) :
    a.outputs.length < (sc.addFreeInputs lists none a notes m b).attempt.outputs.length :=
  ((sc.addFreeInputs_eq_or_lt lists none a notes m b).resolve_left hne).resolve_left
    fun ⟨_, hx⟩ => Nat.lt_irrefl _ (hnotes ▸ hx)

end InputSelection.Examples.FreeOutputRequestCases
