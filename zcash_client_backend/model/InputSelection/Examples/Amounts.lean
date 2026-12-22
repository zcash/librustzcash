import InputSelection.Basic

/-!
# Examples for amounts

Examples of the checked construction and the checked sums of `Zatoshis` at the boundary
of the range. The root module `InputSelection` and the four model modules import no
example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.Amounts

open InputSelection

/-- `ofNat? MAX_MONEY` returns an amount. -/
example : (Zatoshis.ofNat? MAX_MONEY).isSome = true := by decide

/-- `ofNat? (MAX_MONEY + 1)` returns `none`. -/
example : Zatoshis.ofNat? (MAX_MONEY + 1) = none := by decide

/-- The amount `MAX_MONEY`. -/
def maxAmount : Zatoshis := ⟨MAX_MONEY, Nat.le_refl _⟩

/-- The amount 1. -/
def oneZatoshi : Zatoshis := ⟨1, by decide⟩

/-- `add?` returns `none` when the sum exceeds `MAX_MONEY`, and an amount when the sum is
`MAX_MONEY`. -/
example : Zatoshis.add? maxAmount oneZatoshi = none ∧
    (Zatoshis.add? ⟨MAX_MONEY - 1, by decide⟩ oneZatoshi).isSome = true := by
  decide

/-- `sum?` returns `none` when the sum of the list exceeds `MAX_MONEY`. -/
example : Zatoshis.sum? [maxAmount, oneZatoshi] = none := by decide

/-- `sum?` returns the amount 3 for the list of the amounts 1 and 2. -/
example : (Zatoshis.sum? [oneZatoshi, ⟨2, by decide⟩]).map Zatoshis.val = some 3 := by
  decide

end InputSelection.Examples.Amounts
