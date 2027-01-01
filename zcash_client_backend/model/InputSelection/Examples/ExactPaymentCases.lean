import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples of exact payments from notes

Payments in Ironwood from Ironwood notes, with the lists of a change strategy
(`SearchContext.withStrategy`) and without a change memo, each with a view and the outcome of the
request. The fixed contexts `fixedFeePayment` and `twoPayments` are those of the module
`ExactPaymentFixtures`. The examples are:

* a note that pays exactly, for every policy for transparent change and every dust action, and the
  same request with a change memo;
* the first note alone, when a further note is not necessary;
* an account that can receive no change, and one that can receive transparent change alone, with
  each policy for transparent change, also beside a transparent input;
* a payment for which the mode fee is higher with a change output than without one: inputs that pay
  exactly without a change output and with one, and a small surplus above each of the two amounts,
  under each dust action; and inputs that pay exactly with a change output, for a request with a
  change memo;
* the theorem that no change output is worth 0 without a change memo, instantiated.

The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so these
proofs are `decide +kernel`. For the view with two notes, `#guard` evaluates the request.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ExactPaymentCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhMode output)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood noChangeThenP2pkh noChangeLast)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures (toShielded)
open InputSelection.Examples.ExactPaymentFixtures (paid fixedFeePayment twoPayments)

/-! ## One fee

For `fixedFeePayment`, the mode fee is 1,000 with and without a change output. -/

/-- An exact payment. The note of 21,000 pays the payment of 20,000 and the fee 1,000. The
transaction has no change output, for every policy for transparent change and every dust action. The
successor of its change mode is P2PKH change with the policy `requireTransparentChange`, and
Ironwood change with the two other policies. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    proposalFor (fixedFeePayment action) (strategyWith policy)
        (viewWith .ironwood [note 21_000 0] []) =
      paid 21_000 (if policy = .requireTransparentChange then noChangeThenP2pkh
        else noChangeThenIronwood) [] (zat 1_000) := by
  cases policy <;> cases action <;> decide +kernel

/-- The same request with a change memo. With the policy `requireTransparentChange`, no change mode
carries the change memo, and the request has the error for a change memo. With the two other
policies, the transaction has one Ironwood change output, which is worth 0 and carries the change
memo. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    proposalFor ((fixedFeePayment action).withMemo true) (strategyWith policy)
        (viewWith .ironwood [note 21_000 0] []) =
      if policy = .requireTransparentChange then .error .noChangeOutputForMemo
      else paid 21_000 ironwoodOne [zat 0] (zat 1_000) := by
  cases policy <;> cases action <;> decide +kernel

/-- An account that can receive no change: it has no receiver for shielded change and none for a
transparent change output. The change strategy lists a change mode without a change output alone.
The note of 21,000 pays exactly. The note of 21,500 leaves the surplus 500, which has no
destination. The value in the report is `false`: the list has no change mode with a change output.
-/
example :
    let sc := withoutShieldedReceiver (fixedFeePayment .allowDustChange)
    proposalFor sc withoutReceivers (viewWith .ironwood [note 21_000 0] []) =
        paid 21_000 noChangeLast [] (zat 1_000) ∧
      proposalFor sc withoutReceivers (viewWith .ironwood [note 21_500 0] []) =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) false))) := by
  decide +kernel

/-- An account that can receive transparent change alone: it has no receiver for shielded change,
and a P2PKH receiver. With a policy other than `shieldChange`, the note of 30,000 leaves P2PKH
change of 9,000. With the policy `shieldChange`, the change strategy lists a change mode without a
change output alone, and the surplus 9,000 has no destination. The value in the report is `false`:
the list has no change output. The outcome is the same under every dust action, also under
`addDustToFee`: that change mode has no successor, so the wallet pays no surplus as fee. The note of
21,000 pays exactly with every policy. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    let sc := withoutShieldedReceiver (fixedFeePayment action)
    let s := strategyWith policy
    proposalFor sc s (viewWith .ironwood [note 30_000 0] []) =
        (if policy = .shieldChange then
          .ok (.failure (some (.surplusHasNoDestination (zat 9_000) false)))
        else paid 30_000 p2pkhMode [zat 9_000] (zat 1_000)) ∧
      proposalFor sc s (viewWith .ironwood [note 21_000 0] []) =
        paid 21_000 (if policy = .shieldChange then noChangeLast else noChangeThenP2pkh) []
          (zat 1_000) := by
  cases policy <;> cases action <;> decide +kernel

/-- A small surplus under `addDustToFee`, for the same account. The note of 21,500 leaves the
surplus 500, which is below the policy dust threshold 1,000. With a policy other than
`shieldChange`, the change mode without a change output has the P2PKH change output as its
successor, and the transaction pays the surplus as fee, 1,500 in all. With the policy
`shieldChange`, it has no successor, the list has no change output (`false`), and the surplus has no
destination. -/
example (policy : TransparentChangePolicy) :
    proposalFor (withoutShieldedReceiver (fixedFeePayment .addDustToFee)) (strategyWith policy)
        (viewWith .ironwood [note 21_500 0] []) =
      if policy = .shieldChange then
        .ok (.failure (some (.surplusHasNoDestination (zat 500) false)))
      else paid 21_500 noChangeThenP2pkh [] (zat 1_500) := by
  cases policy <;> decide +kernel

/-- A note beside a transparent input, for an account that can receive transparent change alone. The
payment is 20,000 in Ironwood, and the fee is 1,000. The P2PKH output of 10,000 does not cover the
payment and the mode fee alone. Together with the Ironwood note of 15,000 it does. With a policy
other than `shieldChange`, the P2PKH change is 4,000. With the policy `shieldChange`, the surplus
4,000 has no destination, and the list has no change output (`false`), although the transaction
spends a transparent output. -/
example (policy : TransparentChangePolicy) :
    let sc := withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) [p2pkh])
    let v := viewWith .ironwood [note 15_000 0] [output p2pkh 10_000 0]
    proposalFor sc (strategyWith policy) v =
      if policy = .shieldChange then
        .ok (.failure (some (.surplusHasNoDestination (zat 4_000) false)))
      else .ok (.result (paymentProposal [output p2pkh 10_000 0] [note 15_000 0] p2pkhMode
        (zat 4_000))) := by
  cases policy <;> decide +kernel

/-! ## A higher fee with a change output

For `twoPayments` with one or two Ironwood notes, the mode fee is 2,000 without a change output and
3,000 with one. -/

/-- A note of 22,000 pays exactly without a change output, under every dust action. -/
example (action : DustAction) :
    proposalFor (twoPayments action) toShielded (viewWith .ironwood [note 22_000 0] []) =
      paid 22_000 noChangeThenIronwood [] (zat 2_000) := by
  cases action <;> decide +kernel

/- With a further note of 5,000, the wallet still spends the note of 22,000 alone. `List.mergeSort`
does not reduce for two notes under `decide +kernel`, so `#guard` evaluates the request. -/
#guard decide (proposalFor (twoPayments .reject) toShielded
    (viewWith .ironwood [note 22_000 0, note 5_000 1] []) =
  paid 22_000 noChangeThenIronwood [] (zat 2_000))

/-- A surplus of 500 above the exact amount without a change output. The note of 22,500 does not
cover the mode fee with a change output. Under `reject` and `allowDustChange` the surplus has no
destination. The value in the report is `true`: the list has Ironwood change, for which the inputs
are too low. Under `addDustToFee` the transaction pays it as fee. -/
example :
    let v := viewWith .ironwood [note 22_500 0] []
    proposalFor (twoPayments .reject) toShielded v =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) true))) ∧
      proposalFor (twoPayments .allowDustChange) toShielded v =
        .ok (.failure (some (.surplusHasNoDestination (zat 500) true))) ∧
      proposalFor (twoPayments .addDustToFee) toShielded v =
        paid 22_500 noChangeThenIronwood [] (zat 2_500) := by
  decide +kernel

/-- A note of 23,000 pays exactly with a change output, which would then be worth 0. The request has
no change memo. Under every dust action the transaction has no change output, and pays 3,000, the
fee of a transaction with the change output. -/
example (action : DustAction) :
    proposalFor (twoPayments action) toShielded (viewWith .ironwood [note 23_000 0] []) =
      paid 23_000 noChangeThenIronwood [] (zat 3_000) := by
  cases action <;> decide +kernel

/-- The same request with a change memo. The note of 23,000 pays exactly under every dust action,
with one Ironwood change output that is worth 0 and carries the change memo. -/
example (action : DustAction) :
    proposalFor ((twoPayments action).withMemo true) toShielded
        (viewWith .ironwood [note 23_000 0] []) =
      paid 23_000 ironwoodOne [zat 0] (zat 3_000) := by
  cases action <;> decide +kernel

/-- A surplus of 300 above the exact amount with a change output, for a note of 23,300. It is below
the policy dust threshold. Under `reject` the change would be dust. Under `allowDustChange` the
change output is worth 300. Under `addDustToFee` the transaction has no change output, and pays the
surplus 1,300 without a change output on top of the mode fee 2,000. -/
example :
    let v := viewWith .ironwood [note 23_300 0] []
    proposalFor (twoPayments .reject) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 300) (some (zat 1_000))))) ∧
      proposalFor (twoPayments .allowDustChange) toShielded v =
        paid 23_300 ironwoodOne [zat 300] (zat 3_000) ∧
      proposalFor (twoPayments .addDustToFee) toShielded v =
        paid 23_300 noChangeThenIronwood [] (zat 3_300) := by
  decide +kernel

/-! ## The values of the change outputs -/

/-- Without a change memo, no change output of a sound proposal is worth 0, by
`SearchContext.ProposalSound.changeValues_pos`: for every attempt, every list of change modes, all
notes, every change mode and every dust action. -/
example (action : DustAction) {v : WalletView} {a : Attempt} {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (hs : (twoPayments action).ProposalSound v a modes notes m b) :
    ∀ val ∈ b.changeValues.map Zatoshis.val, 0 < val :=
  hs.changeValues_pos rfl

end InputSelection.Examples.ExactPaymentCases
