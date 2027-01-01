import InputSelection.EphemeralRequest
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.PoolSetFixtures

/-!
# Examples of requests that name an ephemeral receiver

Requests that name one ephemeral receiver, with a spend policy that permits value pools, each from a
view:

* a transparent payment that the output at the receiver pays, with Ironwood permitted and not
  usable, permitted and usable, and not permitted, and for an account that can receive change in
  Ironwood;
* a transparent payment that the output does not pay, although a note of a permitted value pool
  would;
* a payment with Ironwood change, to which the wallet adds no free note;
* a send-max with lists from a view and with reports that the example supplies, for everything and
  for the inputs that one transaction can spend;
* the theorems about requests that name an ephemeral receiver, instantiated.

The examples of the payment that the output does not pay, of the free note and of the send-max also
have a request that names one receiver that is not ephemeral. The proposal or the failure of that
request has the notes. The model has the address of each output, and does not connect it with a
receiver that the request names. So every transparent output of a view stands for an output at the
named receiver. The functions that sort the lists of a view use `List.mergeSort`, which does not
reduce under plain `decide`, so the proofs are `decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.EphemeralReceiverCases

open InputSelection
open InputSelection.Examples.Fixtures (allPools note notesOf zat ironwoodOne unlockedAlone)
open InputSelection.Examples.TransparentFixtures (p2pkh fromNU8Rule output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith noPools)
open InputSelection.Examples.PoolSetFixtures (notIronwood notOrchard)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.AllFundsFixtures (allFunds allFundsProposal)
open InputSelection.Examples.AllFundsFailureFixtures (noReports)

/-! ## Requests -/

/-- The fixed context `sc` for a request that names `ephemeral` distinct ephemeral receivers and
`other` distinct other transparent receivers. -/
def naming (sc : SearchContext) (ephemeral other : Nat) : SearchContext :=
  { sc with transparentSources :=
      { sc.transparentSources with ephemeralReceivers := ephemeral, otherReceivers := other } }

/-- A transparent payment of `n` with the fixed fee 1,000. The spend policy permits P2PKH outputs
and the value pools `pools`. The request names `ephemeral` ephemeral receivers and `other` other
transparent receivers. The account can receive shielded change in Ironwood. -/
def pay (n ephemeral other : Nat) (pools : PoolSet) : SearchContext :=
  naming { outputPayment (transparentPayoutOf n) [p2pkh] with permitted := pools } ephemeral other

/-- The view with a P2PKH output of 21,000 and an Ironwood note of 50,000. -/
def outputAndNote : WalletView := viewWith .ironwood [note 50_000 0] [output p2pkh 21_000 0]

/-- The proposal that spends the P2PKH output of 21,000 alone, without a change output and with the
fee 1,000. -/
def outputAlone : Proposal :=
  allFundsProposal (notesOf [] [] []) [output p2pkh 21_000 0] (.noChangeOutput none) [] (zat 1_000)

/-! ## The output at the receiver pays -/

/-- One ephemeral receiver with an output of 21,000, and a transparent payment of 20,000 with the
fee 1,000. The spend policy permits Ironwood. The lists of the view hold the note, although the
wallet makes no query for Ironwood. The proposal spends the output alone when Ironwood is not usable
and when Ironwood is usable and holds a note of 50,000. It is also the proposal of the request whose
spend policy permits no value pool.

The account has no receiver for shielded change in these three requests, because an account can
receive change in Ironwood only when Ironwood is usable. The last request is that with a usable
Ironwood, for an account that can receive change there. The change strategy then lists another
change mode without a change output, whose successor is Ironwood change. The proposal differs from
the others in that change mode alone. -/
example :
    let s := strategyWith .shieldChange
    let sc := withoutShieldedReceiver (pay 20_000 1 0 (.single .ironwood))
    ((listsFor sc s outputAndNote).mostValuable .ironwood unlockedAlone).notes =
        [note 50_000 0] ∧
      proposalFor { sc with usable := notIronwood } s outputAndNote = .ok (.result outputAlone) ∧
      proposalFor sc s outputAndNote = .ok (.result outputAlone) ∧
      proposalFor (sc.withPermitted noPools) s outputAndNote = .ok (.result outputAlone) ∧
      proposalFor (pay 20_000 1 0 (.single .ironwood)) s outputAndNote =
        .ok (.result { outputAlone with
          changeMode := .noChangeOutput (some (.shielded .ironwood)) }) := by
  decide +kernel

/-! ## The output at the receiver does not pay -/

/-- A transparent payment of 40,000 with the fee 1,000. The output of 21,000 at the ephemeral
receiver does not pay, and the request fails: 21,000 is available, and 41,000 is required. The
reason does not count the Ironwood note of 50,000. The request that names one receiver that is not
ephemeral has a proposal, which spends the output and the note, with Ironwood change of 30,000. -/
example :
    let s := strategyWith .shieldChange
    proposalFor (pay 40_000 1 0 (.single .ironwood)) s outputAndNote =
        .ok (.failure (some (.insufficientFunds (zat 21_000) (some (zat 41_000))))) ∧
      proposalFor (pay 40_000 0 1 (.single .ironwood)) s outputAndNote =
        .ok (.result (paymentProposal [output p2pkh 21_000 0] [note 50_000 0] ironwoodOne
          (zat 30_000))) := by
  decide +kernel

/-! ## No free note -/

/-- An Ironwood payment of 20,000 from an output of 25,000, under the standard ZIP 317 rule from NU8
with the marginal fee 1,000. The fee is 3,000, and the change goes to Ironwood. The wallet has an
Ironwood note of 500, which is a dust note. For the request that names one receiver that is not
ephemeral, the wallet adds the note as a free input, and the change is 2,500. For the request that
names an ephemeral receiver, the wallet adds no note, and the change is 2,000. This request has a
payment in Ironwood and Ironwood change, and Ironwood is no value pool of the request. -/
example :
    let s := strategyWith .shieldChange
    let sc := { outputPayment (ironwoodPayoutOf 20_000) [p2pkh] with feeRule := fromNU8Rule }
    let v := viewWith .ironwood [note 500 0] [output p2pkh 25_000 0]
    let expected := fun notes change =>
      { paymentProposal [output p2pkh 25_000 0] notes ironwoodOne change with
        balance := { changeValues := [change], feePaid := zat 3_000 } }
    proposalFor (naming sc 0 1) s v = .ok (.result (expected [note 500 0] (zat 2_500))) ∧
      proposalFor (naming sc 1 0) s v = .ok (.result (expected [] (zat 2_000))) := by
  decide +kernel

/-! ## An all-funds request -/

/-- A send-max to a recipient in Ironwood with the fixed fee 1,000. The spend policy permits P2PKH
outputs and every value pool, and Orchard is not usable. The request names `ephemeral` ephemeral
receivers and `other` other transparent receivers. -/
def sendMaxNaming (ephemeral other : Nat) : AllFundsRequest :=
  .sendMaxToPool (naming { allFunds allPools [p2pkh] (.fixed 1_000) with
    usable := notOrchard } ephemeral other) .ironwood

/-- The reports of storage with an Ironwood note of 4,000 that qualifies in no lock class of the
policy, and an Orchard note of 50,000 in the report on the value pools that are not usable. No other
input is in a report. The numbers are values of the example. The note of 4,000 stands for a locked
note. No view of this module has the two notes. -/
def noteReports : EverythingReports :=
  { noReports with
    unqualified := fun k => .ofValues (if k = .notes .ironwood then [4_000] else [])
    notUsable := fun x => .ofValues (if x = .orchard then [50_000] else []) }

/-- A send-max with an output of 21,000, an Ironwood note of 50,000 and the reports `noteReports`.
The lists are those of the view `outputAndNote`, the value of `WalletView.searchLists` for the
request that names one receiver that is not ephemeral. The example supplies the reports: the model
does not derive them from the view. The reported Orchard note of 50,000 is another note than the
Ironwood note of 50,000 of the view. The fee is fixed, so the floor of every input class is 0. The
request for everything that names an ephemeral receiver has the proposal that spends the output
alone, with the residual 20,000. The request for the inputs that one transaction can spend has the
same proposal. For the request that names one receiver that is not ephemeral, the two reported notes
are the cause of the failure of the request for everything. The proposal for the inputs that one
transaction can spend has the Ironwood note of the view. -/
example :
    let alone := sendMaxNaming 1 0
    let other := sendMaxNaming 0 1
    let lists := outputAndNote.searchLists other.params
    alone.everythingFinal noteReports lists none = .ok (.result outputAlone) ∧
      alone.maxSpendableFinal lists none = .ok (.result outputAlone) ∧
      alone.residualOf outputAlone.candidate = 20_000 ∧
      other.everythingFinal noteReports lists none =
        .ok (.failure (some (.inputsDoNotQualify
          [(.notes .ironwood, { count := 1, total := 4_000, greatest := 4_000 })] [] []
          [(.orchard, { count := 1, total := 50_000, greatest := 50_000 })]))) ∧
      other.maxSpendableFinal lists none = .ok (.result (allFundsProposal
        (notesOf [] [] [note 50_000 0]) [output p2pkh 21_000 0] (.noChangeOutput none) []
        (zat 1_000))) := by
  decide +kernel

/-! ## The theorems -/

/-- The proposal of a payment that names an ephemeral receiver is that of the same request with a
spend policy that permits no value pool, by `SearchContext.functions_withPermitted`. The example is
about every fixed context, every change strategy, all lists and every sweep plan. -/
example (sc : SearchContext) (h : 1 ≤ sc.transparentSources.ephemeralReceivers)
    (s : ChangeStrategy) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    sc.proposeRequestFor s lists splitsOf sweep? =
      (sc.withPermitted noPools).proposeRequestFor s lists splitsOf sweep? := by
  obtain ⟨_, _, _, _, _, _, _, hpropose⟩ := SearchContext.functions_withPermitted h noPools
  rw [hpropose]

/-- The outcomes of an all-funds request that names an ephemeral receiver are those of the same
request with a spend policy that permits no value pool, by
`AllFundsRequest.finalFunctions_withPermitted`. -/
example (q : AllFundsRequest) (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (reports : EverythingReports) (lists : SearchLists) (modes? : Option (List ChangeMode)) :
    q.maxSpendableFinal lists modes? =
        (q.withPermitted noPools).maxSpendableFinal lists modes? ∧
      q.everythingFinal reports lists modes? =
        (q.withPermitted noPools).everythingFinal reports lists modes? := by
  obtain ⟨hmax, heverything⟩ := AllFundsRequest.finalFunctions_withPermitted h noPools
  rw [hmax, heverything]
  exact ⟨rfl, rfl⟩

/-- For lists that agree with the view, no proposal of a payment that names an ephemeral receiver
has a note, by `SearchContext.proposeRequest_notes_eq_nil` and
`SearchContext.requestPools_of_ephemeral`. -/
example (sc : SearchContext) (h : 1 ≤ sc.transparentSources.ephemeralReceivers)
    (lists : SearchLists) (v : WalletView) (hagree : lists.AgreesWith v sc.params)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) (P : Proposal)
    (hP : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) (x : Pool) :
    P.notes x = [] :=
  SearchContext.proposeRequest_notes_eq_nil hagree hP (SearchContext.requestPools_of_ephemeral h x)

/-- Under the assumptions of `AllFundsRequest.Assumptions`, no proposal of an all-funds request that
names an ephemeral receiver has a note, by `AllFundsRequest.maxSpendableFinal_notes_eq_nil`,
`AllFundsRequest.everythingFinal_notes_eq_nil` and `SearchContext.requestPools_of_ephemeral`. -/
example (q : AllFundsRequest) (h : 1 ≤ q.context.transparentSources.ephemeralReceivers)
    (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (modes? : Option (List ChangeMode)) (Q : Proposal)
    (hQ : q.maxSpendableFinal lists modes? = .ok (.result Q) ∨
      q.everythingFinal reports lists modes? = .ok (.result Q)) (x : Pool) : Q.notes x = [] :=
  have hx := SearchContext.requestPools_of_ephemeral h x
  hQ.elim (AllFundsRequest.maxSpendableFinal_notes_eq_nil ha · hx)
    (AllFundsRequest.everythingFinal_notes_eq_nil ha · hx)

/-- No value pool is in the list of the notes of value pools that are not usable, for the send-max
`sendMaxNaming 1 0` and all reports of storage, by `AllFundsRequest.notUsableNotes_of_ephemeral`. -/
example (reports : EverythingReports) : (sendMaxNaming 1 0).notUsableNotes reports = [] :=
  AllFundsRequest.notUsableNotes_of_ephemeral (Nat.le_refl 1) reports

end InputSelection.Examples.EphemeralReceiverCases
