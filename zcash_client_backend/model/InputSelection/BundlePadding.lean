/-!
# The padding of a shielded bundle

This module defines the default padding minimum of a builder (`defaultPaddingMinimum`).
-/

namespace InputSelection

/-- The default padding minimum of a builder: 2. A builder with the default padding gives a
non-empty action bundle at least 2 actions. It gives a non-empty bundle with separate
spends and outputs at least 2 outputs, except in a value pool in the second stage of
closure, where the builder adds no dummy output. The first spend of an empty bundle therefore adds
at most 2 logical actions: exactly 2 for a bundle whose outputs a builder pads and for an
action bundle, and 1 for a bundle with separate spends and outputs in the second stage of
closure. The value is `MIN_SHIELDED_OUTPUTS` of `sapling-crypto` and `DEFAULT_MIN_ACTIONS`
of `orchard`. -/
def defaultPaddingMinimum : Nat := 2

end InputSelection
