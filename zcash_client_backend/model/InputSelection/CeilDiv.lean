/-!
# Division rounded up

This module defines the division of natural numbers rounded up (`ceilDiv`), with which the ZIP 317
rule counts the logical actions of the transparent part of a transaction. Core Lean has no
equivalent of this item.
-/

namespace InputSelection

/-- Division rounded up. The argument `a` is the dividend, and `d` is the divisor. The result is
`(a + d - 1) / d`: for `0 < d`, the least `n` with `a ≤ n * d`, and for `d = 0`, the value 0. -/
def ceilDiv (a d : Nat) : Nat := (a + d - 1) / d

/-- Division rounded up does not fall when the dividend grows: if `a ≤ b`, then
`ceilDiv a d ≤ ceilDiv b d`, for every divisor `d`. -/
theorem ceilDiv_le_ceilDiv {a b : Nat} (h : a ≤ b) (d : Nat) : ceilDiv a d ≤ ceilDiv b d :=
  Nat.div_le_div_right (by omega)

end InputSelection
