import InputSelection.ClassFloor
import InputSelection.TransparentChange

/-!
# The default policy dust thresholds

This module defines the dust output policy with the default thresholds of the wallet
(`DustOutputPolicy.withDefaults`), for a caller that sets no threshold. Under a ZIP 317 rule, the
default threshold of a change output is the floor of the input class of an input that spends the
output (`DustOutputPolicy.withDefaults_dustThreshold`,
`DustOutputPolicy.withDefaults_transparentDustThreshold`). The floor bounds the rise of the mode fee
with one more input of a transparent input class, or with one more note of a value pool that is
already a source (`LayoutContext.modeFeeUnder_addOne_le_classFloor`), and the actual rise can be
smaller. So, in these cases, a change output worth more than the threshold is worth more than its
spend adds to the fee. The first note of a value pool can add more than the floor
(`LayoutContext.modeFeeUnder_addOne_le_firstSpend`). Under a fixed rule, the default threshold of
every change output is the fixed fee.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace DustOutputPolicy

/-- The dust output policy with the default thresholds of the wallet. The argument `lctx` is the
layout context, `rule` is the fee rule of the wallet, and `action` is the dust action. Under a
ZIP 317 rule, the threshold of a shielded change output is the floor of the rule, and the threshold
of a transparent change output is the floor of the input class of an input that spends the output
(`LayoutContext.classFloor`). Under the fixed rule with the fee `fee`, every threshold is `fee`: the
floor of every input class is 0 under that rule. A threshold can exceed `MAX_MONEY`. -/
def withDefaults (lctx : LayoutContext) (rule : FeeRule) (action : DustAction) : DustOutputPolicy :=
  match rule with
  | .zip317 _ _ _ =>
    { action := action
      dustThreshold := rule.floor
      transparentDustThreshold := fun t => lctx.classFloor rule (.transparent t) }
  | .fixed fee => { action := action, dustThreshold := fee }

/-- Under a ZIP 317 rule, the default threshold of a shielded change output is the floor of the
notes of every value pool `x`: a note is the input that spends the output. -/
theorem withDefaults_dustThreshold (lctx : LayoutContext) (marginalFee graceActions : Nat)
    (rates : TransparentRates) (action : DustAction) (x : Pool) :
    (withDefaults lctx (.zip317 marginalFee graceActions rates) action).dustThreshold =
      lctx.classFloor (.zip317 marginalFee graceActions rates) (.notes x) :=
  rfl

/-- Under a ZIP 317 rule, the default threshold of the transparent change output `o` is the floor of
the input class of an input that spends `o`. -/
theorem withDefaults_transparentDustThreshold (lctx : LayoutContext)
    (marginalFee graceActions : Nat) (rates : TransparentRates) (action : DustAction)
    (o : TransparentChange) :
    (withDefaults lctx (.zip317 marginalFee graceActions rates) action).transparentDustThreshold
        o.inputClass =
      lctx.classFloor (.zip317 marginalFee graceActions rates) (.transparent o.inputClass) :=
  rfl

end DustOutputPolicy

end InputSelection
