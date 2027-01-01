import InputSelection.Mode
import InputSelection.TransparentRuleV1

/-!
# Rule V1 without a change output

This module defines what the wallet does with the surplus of a transaction without a change output.
Write `fee` for the mode fee without a change output, `r` for the surplus, `K` for
`maxSurplusToFee`, `aux` for the auxiliary fee (`RuleContext.auxiliaryFee?`), and `Q` for the dust
cutoff of the successor (`DustOutputPolicy.dustCutoff`).

| Dust action | Admits | Fee that the transaction pays |
|---|---|---|
| `reject` | `r = 0`, or `r ≤ K` and `fee + r = aux` | `fee + r` |
| `allowDustChange` | `r = 0`, or `r ≤ K` and `fee + r = aux` | `fee + r` |
| `addDustToFee` | `r = 0`, or `r ≤ K` and `fee + r = aux` | `fee + r` |
| `addDustToFee` | `r ≤ K` and `fee + r < aux + Q` | `fee + r` |

With the mode fee `aux` of the successor, `fee + r - aux` is the value that the change output of the
successor would hold. This value can be negative. When it is exactly 0, the change output would hold
nothing. The wallet then adds a surplus of at most `K` to the fee under every dust action, and the
transaction pays `aux`. Under `addDustToFee`, the wallet also adds a surplus of at most `K` to the
fee when that value is less than `Q` (`SurplusToFee`). Without a successor or without an auxiliary
fee, the wallet admits only the surplus 0. A dust cutoff is a natural number and can exceed
`MAX_MONEY`: the wallet compares natural numbers.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The dust cutoff of a successor: the value with which the wallet compares the value that the
change output of the successor would hold (`SurplusToFee`). The argument `policy` is the dust output
policy. The result is the policy dust threshold for a shielded change output, and
`policy.transparentDustCutoff o` for the transparent change output `o`: the greater of its relay
dust threshold and its policy dust threshold. -/
def DustOutputPolicy.dustCutoff (policy : DustOutputPolicy) : Successor → Nat
  | .shielded _ => policy.dustThreshold
  | .transparent o => policy.transparentDustCutoff o

/-- The condition under which the wallet adds a surplus to the fee in place of a change output. The
argument `settings` is the settings of rule V1, `successor?` is the successor, `aux?` is the
auxiliary fee, `fee` is the mode fee without a change output, and `surplus` is the surplus. With the
successor `s` and the auxiliary fee `aux`, the proposition has two parts. The surplus is at most
`settings.maxSurplusToFee`. And the change output of `s` would hold exactly 0
(`fee + surplus = aux.val`), or the dust action is `addDustToFee` and that change output would hold
less than its dust cutoff (`fee + surplus < aux.val + settings.dustPolicy.dustCutoff s`). Without a
successor or without an auxiliary fee, the proposition is false. -/
def SurplusToFee (settings : ChangeSettings) (successor? : Option Successor)
    (aux? : Option Zatoshis) (fee surplus : Nat) : Prop :=
  match successor?, aux? with
  | some s, some aux =>
    surplus ≤ settings.maxSurplusToFee ∧
      (fee + surplus = aux.val ∨ (settings.dustPolicy.action = .addDustToFee ∧
        fee + surplus < aux.val + settings.dustPolicy.dustCutoff s))
  | some _, none => False
  | none, _ => False

/-- `SurplusToFee` is decidable. The instance is defined by cases on the successor and the auxiliary
fee, so `decide` can evaluate it. -/
instance instDecidableSurplusToFee (settings : ChangeSettings) :
    (successor? : Option Successor) → (aux? : Option Zatoshis) → (fee surplus : Nat) →
      Decidable (SurplusToFee settings successor? aux? fee surplus)
  | some s, some aux, fee, surplus =>
    inferInstanceAs (Decidable (surplus ≤ settings.maxSurplusToFee ∧
      (fee + surplus = aux.val ∨ (settings.dustPolicy.action = .addDustToFee ∧
        fee + surplus < aux.val + settings.dustPolicy.dustCutoff s))))
  | some _, none, _, _ => instDecidableFalse
  | none, _, _, _ => instDecidableFalse

/-- The condition for adding a surplus to the fee holds exactly when some successor `s` and some
auxiliary fee `aux` are present, the surplus is at most the cap, and one of two cases holds:
`fee + surplus` is `aux`, or the dust action is `addDustToFee` and `fee + surplus` is less than
`aux` plus the dust cutoff of `s`. -/
theorem surplusToFee_iff (settings : ChangeSettings) (successor? : Option Successor)
    (aux? : Option Zatoshis) (fee surplus : Nat) :
    SurplusToFee settings successor? aux? fee surplus ↔
      ∃ s aux, successor? = some s ∧ aux? = some aux ∧
        surplus ≤ settings.maxSurplusToFee ∧
        (fee + surplus = aux.val ∨ (settings.dustPolicy.action = .addDustToFee ∧
          fee + surplus < aux.val + settings.dustPolicy.dustCutoff s)) := by
  constructor
  · intro h
    match successor?, aux?, h with
    | some s, some aux, h => exact ⟨s, aux, rfl, rfl, h⟩
  · intro ⟨s, aux, hs, haux, h⟩
    subst hs haux
    exact h

/-- Rule V1 without a change output. The arguments are those of `SurplusToFee`. When the surplus is
0, or the wallet adds it to the fee (`SurplusToFee`), the result has no change value and the fee
`fee + surplus`. Otherwise the result is `none`: the wallet does not admit the surplus. -/
def noChangeRuleV1 (settings : ChangeSettings) (successor? : Option Successor)
    (aux? : Option Zatoshis) (fee surplus : Nat) : Option RuleV1Result :=
  if surplus = 0 ∨ SurplusToFee settings successor? aux? fee surplus then
    some { changeValues := [], feePaid := fee + surplus }
  else
    none

/-- Rule V1 without a change output returns `res` exactly when the surplus is 0 or the wallet adds
it to the fee, and `res` has no change value and the fee `fee + surplus`. -/
theorem noChangeRuleV1_eq_some_iff (settings : ChangeSettings) (successor? : Option Successor)
    (aux? : Option Zatoshis) (fee surplus : Nat) (res : RuleV1Result) :
    noChangeRuleV1 settings successor? aux? fee surplus = some res ↔
      ((surplus = 0 ∨ SurplusToFee settings successor? aux? fee surplus) ∧
        res = { changeValues := [], feePaid := fee + surplus }) := by
  unfold noChangeRuleV1
  rw [Option.ite_none_right_eq_some, Option.some.injEq, eq_comm (a := res)]

/-- A result of rule V1 without a change output has no change value and the fee `fee + surplus`. -/
theorem eq_of_noChangeRuleV1_eq_some {settings : ChangeSettings} {successor? : Option Successor}
    {aux? : Option Zatoshis} {fee surplus : Nat} {res : RuleV1Result}
    (h : noChangeRuleV1 settings successor? aux? fee surplus = some res) :
    res = { changeValues := [], feePaid := fee + surplus } :=
  ((noChangeRuleV1_eq_some_iff ..).mp h).2

/-- Rule V1 without a change output returns a result exactly when the surplus is 0 or the wallet
adds it to the fee. -/
theorem noChangeRuleV1_isSome_iff (settings : ChangeSettings) (successor? : Option Successor)
    (aux? : Option Zatoshis) (fee surplus : Nat) :
    (noChangeRuleV1 settings successor? aux? fee surplus).isSome ↔
      (surplus = 0 ∨ SurplusToFee settings successor? aux? fee surplus) := by
  unfold noChangeRuleV1
  exact Option.isSome_ite

end InputSelection
