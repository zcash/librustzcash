import InputSelection.TransparentOutputs
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples of requests with free transparent inputs

Payments of 20,000 in Ironwood with the ZIP 317 rule with the marginal fee 1,000, each with a view
and the proposal that the wallet returns. The outputs of one kind and one size slot are at one
address, unless the example says otherwise. The examples cover:

* a free P2PKH output beside a P2PKH output of the result, and a further one that would raise the
  fee;
* no free output for a result with P2PKH change and no transparent input;
* an uneconomic coinbase output, which the wallet adds beside Ironwood change, and which it does not
  read with the policy `requireTransparentChange`;
* uneconomic outputs at the address of a post-quantum input: the wallet adds a coinbase output
  beside Ironwood change. With the policy `requireTransparentChange`, it does not read that output,
  and adds an output that is no coinbase output;
* the theorems about the transparent inputs of a proposal, instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.FreeOutputRequestCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase pqSingle p2pkhMode pqChange output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures
  (gracePayment pqCoinbase toShielded proposalWithFee)

/-- A free input beside the transparent input of the result, with 4 grace actions. The P2PKH output
of 30,000 pays, with Ironwood change. The Ironwood bundle has two logical actions, and one or two
P2PKH inputs of 151 bytes have one or two. So the fee is 4,000 with one input and with two, and
5,000 with three. The wallet adds the output of 500 and not the output of 400, and the change is
6,500. The transparent output of the result comes first. -/
example :
    proposalFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 4) toShielded
        (viewWith .ironwood []
          [output p2pkh 400 0, output p2pkh 30_000 1, output p2pkh 500 2]) =
      .ok (.result { paymentProposal [output p2pkh 30_000 1, output p2pkh 500 2] [] ironwoodOne
          (zat 6_500) with
        balance := { changeValues := [zat 6_500], feePaid := zat 4_000 } }) := by
  decide +kernel

/-- A transparent change output alone, with 2 grace actions and an account that can receive P2PKH
change alone. The Ironwood note of 30,000 pays, and the transaction has a P2PKH change output and no
transparent input. The logical action of the change output covers one P2PKH input, so the fee would
stay 3,000 with the output of 500. No input is at the address of that output, and the wallet does
not add it. The change stays 7,000, and the attempt keeps the kind `paymentPool`. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 2
    let onNote := paymentProposal [] [note 30_000 0] p2pkhMode (zat 7_000)
    proposalFor (withoutShieldedReceiver sc) toP2pkh
        (viewWith .ironwood [note 30_000 0] [output p2pkh 500 0]) =
        .ok (.result { onNote with
          attempt := { onNote.attempt with kind := .paymentPool }
          balance := { changeValues := [zat 7_000], feePaid := zat 3_000 } }) ∧
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext onNote.attempt) p2pkhMode
        (Candidate.ofNotes onNote.notes [output p2pkh 500 0]).counts = 3_000 := by
  decide +kernel

/-- An uneconomic coinbase output of 500, with 12 grace actions. The P2PKH output of 40,000 pays.
The coinbase output is at the address of that output. With the policies `shieldChange` and
`transparentChangeAllowed`, the wallet adds the coinbase output, and the Ironwood change is 8,500.
With the policy `requireTransparentChange`, the class of the coinbase output is no source class, and
the wallet does not read the output. The P2PKH change is 8,000. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh, p2pkhCoinbase] 12
    let v := viewWith .ironwood [] [output p2pkh 40_000 0, output p2pkhCoinbase 500 1]
    (∀ s ∈ [toShielded, strategyWith .transparentChangeAllowed], proposalFor sc s v =
        .ok (.result { paymentProposal [output p2pkh 40_000 0, output p2pkhCoinbase 500 1] []
            ironwoodOne (zat 8_500) with
          balance := { changeValues := [zat 8_500], feePaid := zat 12_000 } })) ∧
      (sc.withStrategy toP2pkh).isSourceClass p2pkhCoinbase = false ∧
      proposalFor sc toP2pkh v =
        .ok (.result { paymentProposal [output p2pkh 40_000 0] [] p2pkhMode (zat 8_000) with
          balance := { changeValues := [zat 8_000], feePaid := zat 12_000 } }) := by
  decide +kernel

/-- Uneconomic outputs of 500 at the address of a post-quantum input, with 22 grace actions. The
post-quantum output of 60,000 pays. One input has 7,903 bytes and 10 logical actions, and two have
20. So the fee stays 22,000. With Ironwood change, the wallet adds a coinbase output, and the change
is 18,500. The fact about coinbase outputs changes, and the fact about post-quantum outputs held
before. With the policy `requireTransparentChange`, the class of the coinbase output is no source
class, and the wallet does not read the output. It adds an output that is no coinbase output, beside
post-quantum change. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [pqSingle, pqCoinbase] 22
    let fixed := output pqSingle 60_000 0
    let facts := fun P : Proposal =>
      (P.attempt.sourceSummary.coinbase, P.attempt.sourceSummary.postQuantum)
    let unswept := fun m => proposalWithFee [fixed] [] m (zat 18_000) (zat 22_000)
    let withFree := fun free m => proposalWithFee [fixed, free] [] m (zat 18_500) (zat 22_000)
    proposalFor sc toShielded (viewWith .ironwood [] [fixed, output pqCoinbase 500 1]) =
        .ok (.result (withFree (output pqCoinbase 500 1) ironwoodOne)) ∧
      facts (unswept ironwoodOne) = (false, true) ∧
      facts (withFree (output pqCoinbase 500 1) ironwoodOne) = (true, true) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [] [fixed, output pqCoinbase 500 1]) =
        .ok (.result (unswept (.transparent pqChange))) ∧
      proposalFor sc toP2pkh (viewWith .ironwood [] [fixed, output pqSingle 500 1]) =
        .ok (.result (withFree (output pqSingle 500 1) (.transparent pqChange))) := by
  decide +kernel

/-- With a further post-quantum output that is no coinbase output, the source summary has a
transparent source class and a source class with post-quantum outputs. It has a source class with
coinbase outputs exactly when the attempt has one, by `Attempt.sourceSummary_withSources_append`. -/
example (a : Attempt) :
    (a.withSources a.sources (a.outputs ++ [output pqSingle 500 1])).sourceSummary =
      { pools := a.sources, transparent := true, coinbase := a.sourceSummary.coinbase
        postQuantum := true } := by
  rw [Attempt.sourceSummary_withSources_append, SourceSummary.mk.injEq]
  exact ⟨rfl, Bool.or_true _, Bool.or_false _, Bool.or_true _⟩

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
more transparent inputs than the result, by `SearchContext.addFreeInputs_eq_or_lt`. -/
example (sc : SearchContext) (lists : SearchLists) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance)
    (hnotes : (sc.addFreeInputs lists none a notes m b).notes = notes)
    (hne : sc.addFreeInputs lists none a notes m b ≠
      { attempt := a, notes := notes, changeMode := m, balance := b }) :
    a.outputs.length < (sc.addFreeInputs lists none a notes m b).attempt.outputs.length :=
  ((sc.addFreeInputs_eq_or_lt lists none a notes m b).resolve_left hne).resolve_left
    fun ⟨_, hx⟩ => Nat.lt_irrefl _ (hnotes ▸ hx)

end InputSelection.Examples.FreeOutputRequestCases
