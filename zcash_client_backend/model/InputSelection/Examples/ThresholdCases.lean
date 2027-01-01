import InputSelection.DefaultThresholds
import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.OutputPaymentFixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the thresholds of a change output

The relay dust thresholds of three transparent outputs, the input class of an input that
spends a change output, the default policy dust thresholds under ZIP 317 rules and under a fixed
rule, and payments with a fixed fee for the default thresholds and for a threshold of the caller.

The payments have lists from a view. The functions that sort the lists of a view use
`List.mergeSort`, which does not reduce under plain `decide`, so the proofs about the payments are
`decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ThresholdCases

open InputSelection
open InputSelection.Examples.TransparentFixtures
  (p2pkh pqSingle p2pkhChange p2shChange pqChange p2pkhMode v6Layout v7Layout fromNU8Rule
    beforeNU8Rule output)
open InputSelection.Examples.Fixtures (note zat ironwoodOne)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.ExactPaymentFixtures (paid)
open InputSelection.Examples.NoChangeFixtures (noChangeThenP2pkh noChangeThenIronwood)

/-! ## The thresholds -/

/-- The relay dust thresholds: 54 zatoshis for a P2PKH output of 34 bytes and for a P2SH output of
32 bytes, and 57 zatoshis for a post-quantum output of 42 bytes. -/
example :
    relayDustThreshold p2pkhChange.size = 54 ∧ relayDustThreshold p2shChange.size = 54 ∧
      relayDustThreshold pqChange.size = 57 := by
  decide

/-- An input that spends a change output is in the class of the outputs of its kind and size slot
that are not coinbase outputs. -/
example : p2pkhChange.inputClass = p2pkh ∧ pqChange.inputClass = pqSingle := by decide

/-- One threshold of the caller for every change output: without a second value, the threshold of a
transparent change output is the threshold of a shielded one. -/
example (t : TransparentClass) :
    ({ action := .reject, dustThreshold := 500 } : DustOutputPolicy).transparentDustThreshold t =
      500 :=
  rfl

/-- The default thresholds from NU8, with the marginal fee 1,000. The threshold of a shielded change
output and of a P2PKH change output is 1,000. An input that spends a post-quantum change output has
7,903 bytes and costs ten logical actions, so the threshold of that change output is 10,000. -/
example :
    let policy := DustOutputPolicy.withDefaults v7Layout fromNU8Rule .reject
    policy.dustThreshold = 1_000 ∧ policy.transparentDustThreshold p2pkhChange.inputClass = 1_000 ∧
      policy.transparentDustThreshold pqChange.inputClass = 10_000 := by
  decide

/-- The default thresholds with the input sizes of transaction version 6 and the rates before NU8,
with the marginal fee 1,000. A P2PKH input of 150 bytes costs one logical action, and a P2SH input
of 179 bytes costs two. So the thresholds of a shielded and of a P2PKH change output are 1,000, and
the threshold of a P2SH change output is 2,000. -/
example :
    let policy := DustOutputPolicy.withDefaults v6Layout beforeNU8Rule .reject
    policy.dustThreshold = 1_000 ∧ policy.transparentDustThreshold p2pkhChange.inputClass = 1_000 ∧
      policy.transparentDustThreshold p2shChange.inputClass = 2_000 := by
  decide

/-- Arithmetic on parameters that no one transaction has: the P2PKH input size 151 of transaction
version 7 with the rates before NU8, which have 150 input bytes for one logical action. One byte
more than 150 gives two logical actions and the threshold 2,000. -/
example :
    (DustOutputPolicy.withDefaults v7Layout beforeNU8Rule .reject).transparentDustThreshold
      p2pkhChange.inputClass = 2_000 := by
  decide

/-- Under a fixed rule, every default threshold is 0, for every fee, every dust action and every
transparent change output, by `DustOutputPolicy.withDefaults_dustThreshold`,
`DustOutputPolicy.withDefaults_transparentDustThreshold` and `LayoutContext.classFloor_fixed`. -/
example (fee : Nat) (action : DustAction) (o : TransparentChange) :
    let policy := DustOutputPolicy.withDefaults v7Layout (.fixed fee) action
    policy.dustThreshold = 0 ∧ policy.transparentDustThreshold o.inputClass = 0 :=
  ⟨(DustOutputPolicy.withDefaults_dustThreshold _ _ _ .ironwood).trans
      (LayoutContext.classFloor_fixed ..),
    (DustOutputPolicy.withDefaults_transparentDustThreshold ..).trans
      (LayoutContext.classFloor_fixed ..)⟩

/-- The default thresholds as floors, for every fee rule, by
`DustOutputPolicy.withDefaults_dustThreshold` and
`DustOutputPolicy.withDefaults_transparentDustThreshold`. -/
example (rule : FeeRule) (action : DustAction) (x : Pool) (o : TransparentChange) :
    (DustOutputPolicy.withDefaults v7Layout rule action).dustThreshold =
        v7Layout.classFloor rule (.notes x) ∧
      (DustOutputPolicy.withDefaults v7Layout rule action).transparentDustThreshold o.inputClass =
        v7Layout.classFloor rule (.transparent o.inputClass) :=
  ⟨DustOutputPolicy.withDefaults_dustThreshold ..,
    DustOutputPolicy.withDefaults_transparentDustThreshold ..⟩

/-- The relay dust threshold of every output is positive. -/
example (o : TransparentChange) : 0 < relayDustThreshold o.size :=
  relayDustThreshold_pos o.size

/-! ## Payments with a fixed fee -/

/-- The fixed context of a payment with the payouts `payouts`, the transparent source classes
`classes`, the fixed fee 1,000 and the dust output policy `policy`. The cap `maxSurplusToFee` is
20,000, and the account can receive shielded change in Ironwood. The caller gives no change memo. -/
def payUnder (policy : DustOutputPolicy) (payouts : Payouts) (classes : List TransparentClass) :
    SearchContext :=
  let sc := outputPayment payouts classes
  { sc with settings := { sc.settings with dustPolicy := policy } }

/-- The default dust output policy under the fixed fee 1,000, with the dust action `action`. -/
def defaultPolicy (action : DustAction) : DustOutputPolicy :=
  .withDefaults outputBytesLayout (.fixed 1_000) action

/-- The value of an Ironwood payment of 20,000 from one Ironwood note of 21,500 under the policy
`policy`. The surplus is 500. -/
def payFromNote (policy : DustOutputPolicy) : Except RequestError RequestOutcome :=
  proposalFor (payUnder policy (ironwoodPayoutOf 20_000) []) (strategyWith .shieldChange)
    (viewWith .ironwood [note 21_500 0] [])

/-- With the default thresholds, the surplus of 500 is Ironwood change under every dust action, and
the fee is 1,000. The policy dust threshold is 0. -/
example (action : DustAction) :
    payFromNote (defaultPolicy action) =
      paid 21_500 ironwoodOne [zat 500] (zat 1_000) := by
  cases action <;> decide +kernel

/-- The same payment with the threshold 1,000 of the caller. Under `reject`, the request fails: the
change would be dust, with the surplus 500 and the change threshold 1,000. Under `allowDustChange`,
the 500 are Ironwood change. Under `addDustToFee`, the transaction has no change output, and the fee
is 1,500. -/
example :
    payFromNote { action := .reject, dustThreshold := 1_000 } =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) ∧
      payFromNote { action := .allowDustChange, dustThreshold := 1_000 } =
        paid 21_500 ironwoodOne [zat 500] (zat 1_000) ∧
      payFromNote { action := .addDustToFee, dustThreshold := 1_000 } =
        paid 21_500 noChangeThenIronwood [] (zat 1_500) := by
  decide +kernel

/-- The value of a transparent payment of 20,000 from one P2PKH output of `value`, with P2PKH change
and the default thresholds for the dust action `action`. The argument `h` is a proof that `value` is
positive, which `decide` supplies for a literal `value`. -/
def payFromOutput (action : DustAction) (value : Nat) (h : 0 < value := by decide) :
    Except RequestError RequestOutcome :=
  proposalFor (payUnder (defaultPolicy action) (transparentPayoutOf 20_000) [p2pkh]) toP2pkh
    (viewWith .ironwood [] [output p2pkh value 0 h] (houtputs := List.pairwise_singleton _ _))

/-- The relay dust threshold of P2PKH change applies also with the policy dust threshold 0. With an
output of 21,053, the surplus is 53, below the relay dust threshold 54. The request fails under
`reject` and under `allowDustChange`. Under `addDustToFee`, the transaction has no change output,
and the fee is 1,053. -/
example :
    payFromOutput .reject 21_053 =
        .ok (.failure (some (.changeWouldBeDust (zat 53) (some (zat 54))))) ∧
      payFromOutput .allowDustChange 21_053 =
        .ok (.failure (some (.changeWouldBeDust (zat 53) (some (zat 54))))) ∧
      payFromOutput .addDustToFee 21_053 =
        .ok (.result { paymentProposal [output p2pkh 21_053 0] [] noChangeThenP2pkh (zat 0) with
          balance := { changeValues := [], feePaid := zat 1_053 } }) := by
  decide +kernel

/-- With an output of 21,054, the surplus is 54, and it is P2PKH change under every dust action. The
fee is 1,000. -/
example (action : DustAction) :
    payFromOutput action 21_054 =
      .ok (.result (paymentProposal [output p2pkh 21_054 0] [] p2pkhMode (zat 54))) := by
  cases action <;> decide +kernel

end InputSelection.Examples.ThresholdCases
