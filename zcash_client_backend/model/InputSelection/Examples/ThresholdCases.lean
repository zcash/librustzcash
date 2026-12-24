import InputSelection.DefaultThresholds
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the thresholds of a change output

The relay dust thresholds of three transparent outputs, the input class of an input that
spends a change output, and the default policy dust thresholds under a ZIP 317 rule and under a
fixed rule.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ThresholdCases

open InputSelection
open InputSelection.Examples.TransparentFixtures
  (p2pkh pqSingle p2pkhChange p2shChange pqChange v6Layout v7Layout fromNU8Rule beforeNU8Rule)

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

/-- Under the fixed rule with the fee 10,000, every default threshold is 10,000, although the floor
of every input class is 0. -/
example :
    let policy := DustOutputPolicy.withDefaults v7Layout (.fixed 10_000) .reject
    policy.dustThreshold = 10_000 ∧
      policy.transparentDustThreshold pqChange.inputClass = 10_000 ∧
      v7Layout.classFloor (.fixed 10_000) (.transparent pqChange.inputClass) = 0 := by
  decide

/-- The default thresholds as floors, by `DustOutputPolicy.withDefaults_dustThreshold` and
`DustOutputPolicy.withDefaults_transparentDustThreshold`. -/
example (action : DustAction) (x : Pool) (o : TransparentChange) :
    (DustOutputPolicy.withDefaults v7Layout fromNU8Rule action).dustThreshold =
        v7Layout.classFloor fromNU8Rule (.notes x) ∧
      (DustOutputPolicy.withDefaults v7Layout fromNU8Rule action).transparentDustThreshold
          o.inputClass =
        v7Layout.classFloor fromNU8Rule (.transparent o.inputClass) :=
  ⟨DustOutputPolicy.withDefaults_dustThreshold ..,
    DustOutputPolicy.withDefaults_transparentDustThreshold ..⟩

/-- The relay dust threshold of every output is positive. -/
example (o : TransparentChange) : 0 < relayDustThreshold o.size :=
  relayDustThreshold_pos o.size

end InputSelection.Examples.ThresholdCases
