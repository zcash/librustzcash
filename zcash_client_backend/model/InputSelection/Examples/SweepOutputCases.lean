import InputSelection.RequestProposal
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples of a sweep beside transparent inputs

Payments of 20,000 in Ironwood from a P2PKH output, and a sweep plan for Ironwood:

* a sweep beside a P2PKH output that every candidate spends, with a note of the plan, and with a
  plan that admits no note;
* an uneconomic P2PKH output, which the wallet does not add with a sweep plan that admits no note,
  that gives a sweep, or of which every part of the list fails, and which it adds without a sweep
  plan;
* a result with a P2PKH output and no note, for which the wallet does not sweep;
* no sweep with the policy `requireTransparentChange`, for a plan with a note that is no free input,
  and for a plan with a dust note, which the wallet adds as a free input;
* the theorem that a proposal of a sweep has the transparent inputs of the result, instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so the proofs
on a view are `decide +kernel`. For the requests that sort two or more notes, `#guard` evaluates the
request.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SweepOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhMode output)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.SweepFixtures (noSplits planOf)
open InputSelection.Examples.FreeOutputFixtures

/-- The value of the function for the proposal of a request with Ironwood change, for the lists of
the view `v`, without lists with splits and with the optional sweep plan `sweep?`. -/
def sweptFor (sc : SearchContext) (v : WalletView) (sweep? : Option SweepPlan) :
    Except RequestError RequestOutcome :=
  sc.proposeRequestFor toShielded (listsFor sc toShielded v) noSplits sweep?

/-! A sweep beside a transparent input, with the fixed fee 1,000. The P2PKH output of 10,000 and the
Ironwood note of 15,000 pay together, and Ironwood is the only source value pool. With the note of
300 in the plan, the wallet sweeps it: the proposal keeps the P2PKH output and spends both notes,
for the change 4,300. `List.mergeSort` does not reduce for the two notes of the view under
`decide +kernel`, so `#guard` evaluates the request. -/
#guard decide (sweptFor outputPaymentSearch
    (viewWith .ironwood [note 15_000 0, note 300 7] [output p2pkh 10_000 0])
    (some (planOf [[note 300 7]])) =
  .ok (.result (paymentProposal [output p2pkh 10_000 0] [note 15_000 0, note 300 7] ironwoodOne
    (zat 4_300))))

/-- The same sweep from the result, with the list of the plan written out. For the result with the
P2PKH output of 10,000 and the note of 15,000, the change is 4,000. The wallet keeps the note of
300 of the plan, for the change 4,300, and the transparent input stays the same. -/
example :
    let result := paymentProposal [output p2pkh 10_000 0] [note 15_000 0] ironwoodOne (zat 4_000)
    (outputPaymentSearch.withStrategy toShielded).sweep noSplits result.attempt result.notes
        ironwoodOne result.balance (planOf [[note 300 7]]) =
      paymentProposal [output p2pkh 10_000 0] [note 15_000 0, note 300 7] ironwoodOne
        (zat 4_300) := by
  decide

/-- A plan that admits no note, beside a transparent input, with the fixed fee 1,000. The P2PKH
output of 10,000 and the Ironwood note of 15,000 pay together. The proposal keeps both, for the
change 4,000. -/
example :
    sweptFor outputPaymentSearch
        (viewWith .ironwood [note 15_000 0] [output p2pkh 10_000 0]) (some (planOf [])) =
      .ok (.result (paymentProposal [output p2pkh 10_000 0] [note 15_000 0] ironwoodOne
        (zat 4_000))) := by
  decide +kernel

/-- No free transparent input with a sweep plan that admits no note, with the ZIP 317 rule and 5
grace actions. The P2PKH output of 10,000 and the Ironwood note of 16,000 pay together, for the fee
5,000. The proposal is the unswept proposal: its one transparent input is the output of 10,000, and
the change is 1,000. Without a sweep plan, the wallet adds the P2PKH output of 500, and the change
is 1,500. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5
    let v := viewWith .ironwood [note 16_000 0] [output p2pkh 10_000 0, output p2pkh 500 1]
    sweptFor sc v (some (planOf [])) =
        .ok (.result (proposalWithFee [output p2pkh 10_000 0] [note 16_000 0] ironwoodOne
          (zat 1_000) (zat 5_000))) ∧
      sweptFor sc v none =
        .ok (.result (proposalWithFee [output p2pkh 10_000 0, output p2pkh 500 1] [note 16_000 0]
          ironwoodOne (zat 1_500) (zat 5_000))) := by
  decide +kernel

/-- No free transparent input after a sweep that keeps a note, with the ZIP 317 rule and 5 grace
actions. The P2PKH output of 10,000 and the Ironwood note of 16,000 pay together. The wallet sweeps
the note of 300 of the plan, for the change 1,300 and the fee 5,000. It does not add the uneconomic
P2PKH output of 500. The note of 300 is a dust note, so the oldest-first list has one note, and
`decide +kernel` reduces the request. -/
example :
    sweptFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5)
        (viewWith .ironwood [note 16_000 0, note 300 7]
          [output p2pkh 10_000 0, output p2pkh 500 1])
        (some (planOf [[note 300 7]])) =
      .ok (.result (proposalWithFee [output p2pkh 10_000 0] [note 16_000 0, note 300 7] ironwoodOne
        (zat 1_300) (zat 5_000))) := by
  decide +kernel

/-- Ironwood notes of 16,000, 300 and 200, and P2PKH outputs of 10,000 and 500. -/
def failingView : WalletView :=
  viewWith .ironwood [note 16_000 0, note 300 7, note 200 8]
    [output p2pkh 10_000 0, output p2pkh 500 1]

/-- A sweep plan with a list of which every part fails, with the ZIP 317 rule and 5 grace actions.
The Ironwood bundle has two logical actions with the first note of the list, and three with both.
Each number is more than the 1 of the plan. The proposal is the unswept proposal, with the change
1,000. The oldest-first list has one note, the note of 16,000, and `decide +kernel` reduces the
request. -/
example :
    sweptFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5) failingView
        (some { planOf [[note 300 7, note 200 8]] with maxActions := 1 }) =
      .ok (.result (proposalWithFee [output p2pkh 10_000 0] [note 16_000 0] ironwoodOne (zat 1_000)
        (zat 5_000))) := by
  decide +kernel

/-! The same view without the plan. The wallet adds both dust notes and the output of 500, for the
change 2,000 and the fee 5,000. The dust notes come from the most-valuable list, and
`List.mergeSort` does not reduce for its three notes under `decide +kernel`, so `#guard` evaluates
the request. -/
#guard decide (sweptFor (gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5) failingView none =
  .ok (.result (proposalWithFee [output p2pkh 10_000 0, output p2pkh 500 1]
    [note 16_000 0, note 300 7, note 200 8] ironwoodOne (zat 2_000) (zat 5_000))))

/-- A result with a P2PKH output and no note, with 5 grace actions. The P2PKH output of 30,000 pays
alone, so the result has no source value pool, and the wallet does not sweep the note of 15,000 of
the plan. It adds the P2PKH output of 500, and the change is 5,500. -/
example :
    let sc := gracePayment (ironwoodPayoutOf 20_000) [p2pkh] 5
    let P := proposalWithFee [output p2pkh 30_000 0, output p2pkh 500 1] [] ironwoodOne (zat 5_500)
      (zat 5_000)
    let plan := planOf [[note 15_000 0]]
    (sc.withStrategy toShielded).sweepPlan? P.attempt (some plan) = none ∧
      sweptFor sc
        (viewWith .ironwood [note 15_000 0] [output p2pkh 30_000 0, output p2pkh 500 1])
        (some plan) = .ok (.result P) := by
  decide +kernel

/-! ## No sweep with the policy `requireTransparentChange` -/

/-! A plan with a note that is no free input, with the fixed fee 1,000. The view has Ironwood notes
of 30,000 and 300, and the plan has the note of 300. With the policy `shieldChange`, the wallet
sweeps the note, and the Ironwood change is 9,300. With the policy `requireTransparentChange`, the
wallet does not sweep. The floor is 0 for a fixed fee, so the note of 300 is no dust note, and the
wallet does not add it as a free input. The P2PKH change is 9,000, with the plan and without it.
`List.mergeSort` does not reduce for the two notes of the view under `decide +kernel`, so `#guard`
evaluates the request. -/
#guard
    let sc := outputPayment (ironwoodPayoutOf 20_000) []
    let v := viewWith .ironwood [note 30_000 0, note 300 7] []
    let propose := fun s sweep? => sc.proposeRequestFor s (listsFor sc s v) noSplits sweep?
    let onNotes := fun notes m change =>
      let P := paymentProposal [] notes m change
      { P with attempt := { P.attempt with kind := .paymentPool } }
    let plan := planOf [[note 300 7]]
    propose toShielded (some plan) =
        .ok (.result (onNotes [note 30_000 0, note 300 7] ironwoodOne (zat 9_300))) ∧
      propose toP2pkh (some plan) =
        .ok (.result (onNotes [note 30_000 0] p2pkhMode (zat 9_000))) ∧
      propose toP2pkh none = .ok (.result (onNotes [note 30_000 0] p2pkhMode (zat 9_000)))

/-! A plan with a dust note and a note above the floor, with the ZIP 317 rule and 5 grace actions.
The floor is 1,000, and the fee stays 5,000. The view has Ironwood notes of 30,000, 2,000 and 300,
and the plan has the last two. With the policy `shieldChange`, the wallet sweeps both, and the
Ironwood change is 7,300. With the policy `requireTransparentChange`, the wallet does not sweep. It
adds the note of 300 as a free input and not the note of 2,000, and the P2PKH change is 5,300, with
the plan and without it. `#guard` evaluates the request, as above. -/
#guard
    let sc := gracePayment (ironwoodPayoutOf 20_000) [] 5
    let v := viewWith .ironwood [note 30_000 0, note 2_000 6, note 300 7] []
    let propose := fun s sweep? => sc.proposeRequestFor s (listsFor sc s v) noSplits sweep?
    let onNotes := fun notes m change =>
      let P := proposalWithFee [] notes m change (zat 5_000)
      { P with attempt := { P.attempt with kind := .paymentPool } }
    let plan := planOf [[note 2_000 6, note 300 7]]
    propose toShielded (some plan) =
        .ok (.result (onNotes [note 30_000 0, note 2_000 6, note 300 7] ironwoodOne
          (zat 7_300))) ∧
      propose toP2pkh (some plan) =
        .ok (.result (onNotes [note 30_000 0, note 300 7] p2pkhMode (zat 5_300))) ∧
      propose toP2pkh none =
        .ok (.result (onNotes [note 30_000 0, note 300 7] p2pkhMode (zat 5_300)))

/-- With the policy `requireTransparentChange`, the proposal of a request is the same for every
sweep plan as without one, by `SearchContext.proposeRequestFor_of_requireTransparentChange`, for
every request, every view and every function `splitsOf`. -/
example (sc : SearchContext) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (plan : SweepPlan) :
    sc.proposeRequestFor toP2pkh lists splitsOf (some plan) =
      sc.proposeRequestFor toP2pkh lists splitsOf none :=
  sc.proposeRequestFor_of_requireTransparentChange rfl lists splitsOf (some plan)

/-! ## The transparent inputs of a sweep -/

/-- The proposal of a sweep for a plan of `planOf` has the transparent inputs that every candidate
of the attempt `a` of the result spends, by `SearchContext.sweep_attempt`. The hypotheses are that
the unswept proposal is sound, and that Ironwood is a source value pool of `a`. -/
example {sc : SearchContext} {v : WalletView} {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (hu : sc.ProposalSound v a modes notes m b) (hsource : a.sources .ironwood = true)
    (lists : List (List Note)) :
    (sc.sweep noSplits a notes m b (planOf lists)).attempt.outputs = a.outputs := by
  rw [SearchContext.sweep_attempt hu hsource]

end InputSelection.Examples.SweepOutputCases
