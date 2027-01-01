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

/-- For a positive divisor, division rounded up is at most `n` exactly when the dividend is at most
`n` times the divisor: if `0 < d`, then `ceilDiv a d ≤ n ↔ a ≤ n * d`. -/
theorem ceilDiv_le_iff {a d n : Nat} (hd : 0 < d) : ceilDiv a d ≤ n ↔ a ≤ n * d := by
  unfold ceilDiv
  rw [Nat.div_le_iff_le_mul_add_pred hd, Nat.mul_comm d n]
  omega

/-- Division rounded up of 0 is 0, for every divisor `d`. -/
theorem ceilDiv_zero_left (d : Nat) : ceilDiv 0 d = 0 := by
  unfold ceilDiv
  cases d with
  | zero => rfl
  | succ d => exact Nat.div_eq_of_lt (by omega)

/-- Division rounded up of a sum is at most the sum of the divisions rounded up:
`ceilDiv (a + b) d ≤ ceilDiv a d + ceilDiv b d`, for every divisor `d`. -/
theorem ceilDiv_add_le (a b d : Nat) : ceilDiv (a + b) d ≤ ceilDiv a d + ceilDiv b d := by
  cases Nat.eq_zero_or_pos d with
  | inl hd =>
    subst hd
    unfold ceilDiv
    rw [Nat.div_zero]
    exact Nat.zero_le _
  | inr hd =>
    rw [ceilDiv_le_iff hd, Nat.add_mul]
    have ha := (ceilDiv_le_iff (a := a) hd).mp (Nat.le_refl _)
    have hb := (ceilDiv_le_iff (a := b) hd).mp (Nat.le_refl _)
    omega

/-- Division rounded up of `n * d + a` by a positive divisor `d` is `n` plus the division of `a`
rounded up: if `0 < d`, then `ceilDiv (n * d + a) d = n + ceilDiv a d`. -/
theorem ceilDiv_mul_add (n a : Nat) {d : Nat} (hd : 0 < d) :
    ceilDiv (n * d + a) d = n + ceilDiv a d := by
  unfold ceilDiv
  have h : n * d + a + d - 1 = (a + d - 1) + d * n := by
    rw [Nat.mul_comm]
    omega
  rw [h, Nat.add_mul_div_left _ _ hd, Nat.add_comm]

/-- A positive factor of the dividend and of the divisor does not change the division rounded up:
if `0 < w`, then `ceilDiv (w * s) (w * d) = ceilDiv s d`. -/
theorem ceilDiv_mul_mul {w : Nat} (hw : 0 < w) (s d : Nat) :
    ceilDiv (w * s) (w * d) = ceilDiv s d := by
  cases Nat.eq_zero_or_pos d with
  | inl hd =>
    subst hd
    unfold ceilDiv
    rw [Nat.mul_zero, Nat.div_zero, Nat.div_zero]
  | inr hd =>
    have hwd : 0 < w * d := Nat.mul_pos hw hd
    apply Nat.le_antisymm
    · rw [ceilDiv_le_iff hwd]
      have hs := (ceilDiv_le_iff (a := s) hd).mp (Nat.le_refl _)
      calc w * s ≤ w * (ceilDiv s d * d) := Nat.mul_le_mul_left w hs
        _ = ceilDiv s d * (w * d) := by rw [Nat.mul_left_comm]
    · rw [ceilDiv_le_iff hd]
      have hws := (ceilDiv_le_iff (a := w * s) hwd).mp (Nat.le_refl _)
      have h : w * s ≤ w * (ceilDiv (w * s) (w * d) * d) := by
        calc w * s ≤ ceilDiv (w * s) (w * d) * (w * d) := hws
          _ = w * (ceilDiv (w * s) (w * d) * d) := by rw [Nat.mul_left_comm]
      exact Nat.le_of_mul_le_mul_left h hw

/-- Division rounded up does not fall when the dividend grows: if `a ≤ b`, then
`ceilDiv a d ≤ ceilDiv b d`, for every divisor `d`. -/
theorem ceilDiv_le_ceilDiv {a b : Nat} (h : a ≤ b) (d : Nat) : ceilDiv a d ≤ ceilDiv b d :=
  Nat.div_le_div_right (by omega)

end InputSelection
