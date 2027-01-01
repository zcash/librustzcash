import InputSelection.ClassFloor
import InputSelection.TransparentChange

/-!
# The default policy dust thresholds

This module defines the dust output policy with the default thresholds of the wallet
(`DustOutputPolicy.withDefaults`), for a caller that sets no threshold. Under every fee rule, the
default threshold of a change output is the floor of the input class of an input that spends the
output (`DustOutputPolicy.withDefaults_dustThreshold`,
`DustOutputPolicy.withDefaults_transparentDustThreshold`). The fee rule states the floor:
`FeeRule.floor` for a note, and `FeeRule.transparentInputFloor` for a transparent input of a given
size. Under a fixed rule the floor of every input class is 0 (`LayoutContext.classFloor_fixed`), so
every default threshold is 0.

The floor bounds the rise of the mode fee with one more input of a transparent input class, or with
one more note of a value pool that is already a source
(`LayoutContext.modeFeeUnder_addOne_le_classFloor`), and the actual rise can be smaller. So, in
these cases, a change output worth more than the threshold is worth more than its spend adds to the
fee. The first note of a value pool can add more than the floor
(`LayoutContext.modeFeeUnder_addOne_le_firstSpend`).

With the policy dust threshold 0, no positive surplus is below the policy dust threshold. The relay
dust threshold of a transparent change output (`relayDustThreshold`) does not depend on the policy
and still applies.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace DustOutputPolicy

/-- The dust output policy with the default thresholds of the wallet. The argument `lctx` is the
layout context, `rule` is the fee rule of the wallet, and `action` is the dust action. The threshold
of a shielded change output is the floor of the rule (`FeeRule.floor`). The threshold of a
transparent change output is the floor of the input class of an input that spends the output
(`LayoutContext.classFloor`). Under a fixed rule, every threshold is 0. A threshold can exceed
`MAX_MONEY`. -/
def withDefaults (lctx : LayoutContext) (rule : FeeRule) (action : DustAction) : DustOutputPolicy :=
  { action := action
    dustThreshold := rule.floor
    transparentDustThreshold := fun t => lctx.classFloor rule (.transparent t) }

/-- The default threshold of a shielded change output is the floor of the notes of every value pool
`x`, under every fee rule: a note is the input that spends the output. -/
theorem withDefaults_dustThreshold (lctx : LayoutContext) (rule : FeeRule) (action : DustAction)
    (x : Pool) :
    (withDefaults lctx rule action).dustThreshold = lctx.classFloor rule (.notes x) :=
  rfl

/-- The default threshold of the transparent change output `o` is the floor of the input class of an
input that spends `o`, under every fee rule. -/
theorem withDefaults_transparentDustThreshold (lctx : LayoutContext) (rule : FeeRule)
    (action : DustAction) (o : TransparentChange) :
    (withDefaults lctx rule action).transparentDustThreshold o.inputClass =
      lctx.classFloor rule (.transparent o.inputClass) :=
  rfl

end DustOutputPolicy

end InputSelection
