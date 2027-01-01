import InputSelection.TransparentLayout
import InputSelection.CeilDiv

/-!
# Fee rules, the floor and the minimum fee

This module defines the rates of the transparent part of a ZIP 317 rule (`TransparentRates`) and the
two fee rules of the model (`FeeRule`): the ZIP 317 rule and the fixed rule. For each fee rule, it
defines the fee for a number of logical actions (`FeeRule.fee`), the floor (`FeeRule.floor`), the
least fee of any transaction (`FeeRule.minimumFee`), and the cap on a surplus that the wallet adds
to the fee (`FeeRule.maxSurplusToFee`).

## Terms of ZIP 317

ZIP 317 defines three terms that this module uses.

* A logical action is the unit of the ZIP 317 fee. The logical actions of a transaction
  are the sum of the logical actions of its shielded bundles and the logical actions of
  its transparent part.
* The marginal fee is the fee in zatoshis for each logical action. Under the standard
  ZIP 317 rule, the marginal fee depends on the target height: 5,000 zatoshis before the
  fee reduction of ZIP 2009, and 1,000 zatoshis from it. A non-standard ZIP 317 rule has
  its own marginal fee at every height. In the model, the marginal fee is a parameter of
  the rule.
* The grace actions are a number of logical actions. Under ZIP 317, a transaction with
  fewer logical actions pays the fee of the grace actions. The standard number of grace
  actions is 2 (`GRACE_ACTIONS`).

Under ZIP 317, the fee of a transaction with `n` logical actions is the marginal fee times
the larger of the grace actions and `n`.

## The floor

The floor of a fee rule is the greatest difference between the fee for `n + 1` logical
actions and the fee for `n` logical actions, over all `n`. The fees are natural numbers,
and the difference is taken before any test of the range of `Zatoshis`. The floor is the
marginal fee for the ZIP 317 rule, and 0 for the fixed rule. The difference is at most the
floor for every `n` (`FeeRule.fee_succ_le`), and equals the floor for some `n`
(`FeeRule.exists_fee_succ_eq`, `FeeRule.floor_le_of_fee_succ_le`).

The fee rule states its floor: `FeeRule.floor` depends on the rule alone. The rule also states the
floor of a transparent input of a given class and size (`FeeRule.transparentInputFloor`). The
default policy dust thresholds are these floors (`DustOutputPolicy.withDefaults`).

## The released fee rules

In the model, the fee is a function of a number of logical actions. A fee rule also has a count of
the logical actions of the transparent part of a transaction (`FeeRule.transparentActions`). Under
the ZIP 317 rule they are the greater of the input actions and the output actions:
`ceilDiv (w * T + P) (w * D)` and `ceilDiv O U`, for the legacy input bytes `T`, the post-quantum
input bytes `P`, the output bytes `O`, and the rates `D`, `U` and `w` of the rule. Under the fixed
rule they are 0. The released rules of `zcash_primitives` take the counts of each bundle and the
sizes of the transparent inputs and outputs, and compute in bounded integers. `fee_required` of
`zip317::FeeRule` returns an error for an input of unknown size, for a sum of sizes or a count that
leaves the range of its integer type, and for a fee above `MAX_MONEY`. The model computes the sizes,
the actions and the fee in natural numbers. In the model, a rule can have any natural numbers as its
parameters, also numbers with which the released code cannot construct a rule:
`FeeRule::non_standard` refuses a zero `D` or `U`. With `D = 0` or `w = 0` the model has no input
action, and with `U = 0` no output action. For every rule, the checked fee is absent exactly when
the fee as a natural number exceeds `MAX_MONEY`.
-/

namespace InputSelection

/-! ## The rates of the transparent part -/

/-- The numbers with which a ZIP 317 rule counts the transparent part of a transaction, at one
target height. The field `inputBytesPerAction` is the number of legacy input bytes for one logical
action, `outputBytesPerAction` the number of output bytes for one logical action, and
`legacyByteWeight` the number of post-quantum input bytes that count as one legacy input byte. -/
structure TransparentRates where
  /-- The number of legacy input bytes for one logical action: `legacy_input_bytes_per_action` of
  `zip317::FeeRule`. For the standard rule, 160 from NU8 and 150 before. -/
  inputBytesPerAction : Nat
  /-- The number of output bytes for one logical action: `p2pkh_standard_output_size` of
  `zip317::FeeRule`. For the standard rule, the size of a P2PKH output (`p2pkhOutputSize`). -/
  outputBytesPerAction : Nat
  /-- The number of post-quantum input bytes that count as one legacy input byte: 5 from NU8
  (`PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE`), and 1 before NU8. The number depends on the target
  height alone, also for a rule from `FeeRule::non_standard`. -/
  legacyByteWeight : Nat
  deriving DecidableEq, Repr

namespace TransparentRates

/-- The rates of the standard ZIP 317 rule before NU8: 150 legacy input bytes and 34 output bytes
for one logical action, and the weight 1. -/
def standardBeforeNU8 : TransparentRates :=
  { inputBytesPerAction := 150, outputBytesPerAction := p2pkhOutputSize, legacyByteWeight := 1 }

/-- The rates of the standard ZIP 317 rule from NU8: 160 legacy input bytes and 34 output bytes for
one logical action, and the weight 5. -/
def standardFromNU8 : TransparentRates :=
  { inputBytesPerAction := 160, outputBytesPerAction := p2pkhOutputSize, legacyByteWeight := 5 }

/-- The divisor of the input actions: `w * D`. The argument `r` is the rates. The result is
`r.legacyByteWeight * r.inputBytesPerAction`. The result is 0 when `r.legacyByteWeight = 0` or
`r.inputBytesPerAction = 0`. -/
def inputDivisor (r : TransparentRates) : Nat :=
  r.legacyByteWeight * r.inputBytesPerAction

/-- The logical actions of the transparent part of a transaction under ZIP 317. The argument `r` is
the rates, and `tl` is the transparent part. The result is the greater of the input actions
`ceilDiv (tl.weightedInputBytes r.legacyByteWeight) r.inputDivisor` and the output actions
`ceilDiv tl.outputBytes r.outputBytesPerAction`. With the divisor 0, `ceilDiv` is 0: a rule with
`r.inputDivisor = 0` has no input action, and a rule with `r.outputBytesPerAction = 0` has no
output action. -/
def actions (r : TransparentRates) (tl : TransparentLayout) : Nat :=
  max (ceilDiv (tl.weightedInputBytes r.legacyByteWeight) r.inputDivisor)
    (ceilDiv tl.outputBytes r.outputBytesPerAction)

/-- The logical actions of the transparent part do not fall when its numbers grow: if
`TransparentLayout.NumbersLe tl tl'`, then `r.actions tl ≤ r.actions tl'`. -/
theorem actions_le_of_numbersLe {tl tl' : TransparentLayout} (h : tl.NumbersLe tl')
    (r : TransparentRates) : r.actions tl ≤ r.actions tl' := by
  have hin := ceilDiv_le_ceilDiv
    (TransparentLayout.weightedInputBytes_le_of_numbersLe h r.legacyByteWeight) r.inputDivisor
  have hout := ceilDiv_le_ceilDiv h.outputBytes_le r.outputBytesPerAction
  unfold actions
  omega

/-- One more input of a transparent input class adds at most `ceilDiv a (w * D)` to the logical
actions of the transparent part, with `a = t.byteWeight w * tl.inputSize t`: the bound holds for
every transparent part, also for the first input of the class. -/
theorem actions_addOne_le (r : TransparentRates) (tl : TransparentLayout) (t : TransparentClass) :
    r.actions (tl.addOne t) ≤
      r.actions tl + ceilDiv (t.byteWeight r.legacyByteWeight * tl.inputSize t) r.inputDivisor := by
  have h := ceilDiv_add_le (tl.weightedInputBytes r.legacyByteWeight)
    (t.byteWeight r.legacyByteWeight * tl.inputSize t) r.inputDivisor
  unfold actions
  rw [TransparentLayout.weightedInputBytes_addOne]
  have ho : (tl.addOne t).outputBytes = tl.outputBytes := rfl
  rw [ho]
  omega

/-- One more input of a transparent input class adds exactly `ceilDiv a (w * D)` to the logical
actions of the transparent part, when the weighted input bytes are a multiple of a positive divisor
and the input actions are at least the output actions. Let `0 < r.inputDivisor`, let the weighted
input bytes of `tl` be `n * r.inputDivisor`, and let the output actions of `tl` be at most `n`.
Then the logical actions with one more input of `t` are those of `tl` plus
`ceilDiv (t.byteWeight r.legacyByteWeight * tl.inputSize t) r.inputDivisor`, and those of `tl` are
`n`. -/
theorem actions_addOne_eq {r : TransparentRates} {tl : TransparentLayout} {n : Nat}
    (hpos : 0 < r.inputDivisor) (hw : tl.weightedInputBytes r.legacyByteWeight = n * r.inputDivisor)
    (hout : ceilDiv tl.outputBytes r.outputBytesPerAction ≤ n) (t : TransparentClass) :
    r.actions tl = n ∧
      r.actions (tl.addOne t) =
        r.actions tl +
          ceilDiv (t.byteWeight r.legacyByteWeight * tl.inputSize t) r.inputDivisor := by
  have hn : ceilDiv (n * r.inputDivisor) r.inputDivisor = n := by
    rw [← Nat.add_zero (n * r.inputDivisor), ceilDiv_mul_add n 0 hpos, ceilDiv_zero_left,
      Nat.add_zero]
  have ho : (tl.addOne t).outputBytes = tl.outputBytes := rfl
  unfold actions
  rw [TransparentLayout.weightedInputBytes_addOne, hw, ceilDiv_mul_add _ _ hpos, hn, ho]
  omega

end TransparentRates

/-! ## Fee rules -/

/-- A fee rule: the rule under which the wallet computes the fee of a transaction from the
logical actions of the transaction. -/
inductive FeeRule where
  /-- The ZIP 317 rule with the marginal fee `marginalFee` in zatoshis for each logical
  action, `graceActions` grace actions, and the rates `rates` of its transparent part. The fee for
  `n` logical actions is `marginalFee * max graceActions n`. The rule is `zip317::FeeRule` of
  `zcash_primitives`, at one target height. -/
  | zip317 (marginalFee graceActions : Nat) (rates : TransparentRates)
  /-- The fixed rule with the fee `fee` in zatoshis for every transaction. The rule is
  `fixed::FeeRule` of `zcash_primitives`. -/
  | fixed (fee : Nat)
  deriving DecidableEq, Repr

/-- `GRACE_ACTIONS` of ZIP 317: the standard number of grace actions, 2. -/
def zip317GraceActions : Nat := 2

/-- `DUST_TO_FEE_CAP_MINIMUM_FEES` of `zcash_client_backend`: 10. The wallet adds a
surplus to the fee only if the surplus is at most this number times the minimum fee of the
standard ZIP 317 rule. -/
def dustToFeeCapMinimumFees : Nat := 10

namespace FeeRule

/-- The standard ZIP 317 rule at one target height. The argument `marginalFee` is the
marginal fee of the standard schedule in zatoshis at the target height, and `rates` is the rates
of the standard rule at the target height (`TransparentRates.standardBeforeNU8` or
`TransparentRates.standardFromNU8`). The result is `zip317 marginalFee zip317GraceActions rates`.
The rule is `zip317::FeeRule::standard` of `zcash_primitives`, at one target height. -/
def standard (marginalFee : Nat) (rates : TransparentRates) : FeeRule :=
  zip317 marginalFee zip317GraceActions rates

/-- The fee for a number of logical actions. The argument `rule` is the fee rule, and `n`
is the number of logical actions of the transaction. The result in zatoshis is
`marginalFee * max graceActions n` for the rule `zip317 marginalFee graceActions rates`, and
`fee` for the rule `fixed fee`. -/
def fee (rule : FeeRule) (n : Nat) : Nat :=
  match rule with
  | zip317 marginalFee graceActions _ => marginalFee * max graceActions n
  | fixed fee => fee

/-- The floor of a fee rule: the greatest difference in zatoshis between the fee for
`n + 1` logical actions and the fee for `n` logical actions, over all `n`. The argument
`rule` is the fee rule. The result is `marginalFee` for the rule
`zip317 marginalFee graceActions rates`, and 0 for a fixed rule. For every `n`, the
difference is at most the floor (`FeeRule.fee_succ_le`), and for some `n` it is the floor
(`FeeRule.exists_fee_succ_eq`). -/
def floor (rule : FeeRule) : Nat :=
  match rule with
  | zip317 marginalFee _ _ => marginalFee
  | fixed _ => 0

/-- The minimum fee of a fee rule: the least fee in zatoshis under the rule for any
number of logical actions. The argument `rule` is the fee rule. The result is
`marginalFee * graceActions` for the rule `zip317 marginalFee graceActions rates`, and `fee` for
the rule `fixed fee`. For the standard ZIP 317 rule, the result is
`zip317::minimum_fee` of `zcash_primitives`. -/
def minimumFee (rule : FeeRule) : Nat :=
  match rule with
  | zip317 marginalFee graceActions _ => marginalFee * graceActions
  | fixed fee => fee

/-- The logical actions of the transparent part of a transaction under a fee rule. The argument
`rule` is the fee rule, and `tl` is the transparent part. The result is `rates.actions tl` for the
rule `zip317 marginalFee graceActions rates`, and 0 for a fixed rule. -/
def transparentActions (rule : FeeRule) (tl : TransparentLayout) : Nat :=
  match rule with
  | zip317 _ _ rates => rates.actions tl
  | fixed _ => 0

/-- The floor of a transparent input class: the greatest amount by which the fee of a transaction
with one more input of the class exceeds the fee without it, for the same shielded bundles and
transparent outputs. The argument `rule` is the fee rule, `t` is the class, and `size` is the size
of one input of `t`. The result is
`marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * size) rates.inputDivisor` for the
rule `zip317 marginalFee graceActions rates`, and 0 for a fixed rule. -/
def transparentInputFloor (rule : FeeRule) (t : TransparentClass) (size : Nat) : Nat :=
  match rule with
  | zip317 marginalFee _ rates =>
    marginalFee * ceilDiv (t.byteWeight rates.legacyByteWeight * size) rates.inputDivisor
  | fixed _ => 0

/-- The cap on a surplus that the wallet adds to the fee, for a fee rule. The argument
`rule` is the fee rule. The result is `dustToFeeCapMinimumFees * rule.minimumFee`. The
wallet sets `ChangeSettings.maxSurplusToFee` to this value for the standard ZIP 317 rule
at the target height (`FeeRule.standard`), whatever the fee rule of its change
strategy. -/
def maxSurplusToFee (rule : FeeRule) : Nat :=
  dustToFeeCapMinimumFees * rule.minimumFee

/-! ### The values of each rule -/

/-- The fee under the ZIP 317 rule for `n` logical actions is
`marginalFee * max graceActions n`. -/
@[simp]
theorem fee_zip317 (marginalFee graceActions : Nat) (rates : TransparentRates) (n : Nat) :
    (zip317 marginalFee graceActions rates).fee n = marginalFee * max graceActions n :=
  rfl

/-- The logical actions of the transparent part under the ZIP 317 rule with the rates `rates` are
the greater of `ceilDiv (tl.weightedInputBytes w) (w * D)` and `ceilDiv tl.outputBytes U`, for
`w = rates.legacyByteWeight`, `D = rates.inputBytesPerAction` and
`U = rates.outputBytesPerAction`. -/
theorem transparentActions_zip317 (marginalFee graceActions : Nat) (rates : TransparentRates)
    (tl : TransparentLayout) :
    (zip317 marginalFee graceActions rates).transparentActions tl =
      max (ceilDiv (tl.weightedInputBytes rates.legacyByteWeight)
          (rates.legacyByteWeight * rates.inputBytesPerAction))
        (ceilDiv tl.outputBytes rates.outputBytesPerAction) :=
  rfl

/-- The logical actions of the transparent part do not fall when its numbers grow, under every fee
rule: if `TransparentLayout.NumbersLe tl tl'`, then
`rule.transparentActions tl ≤ rule.transparentActions tl'`. -/
theorem transparentActions_le_of_numbersLe {tl tl' : TransparentLayout} (h : tl.NumbersLe tl')
    (rule : FeeRule) : rule.transparentActions tl ≤ rule.transparentActions tl' := by
  cases rule with
  | zip317 _ _ rates => exact rates.actions_le_of_numbersLe h
  | fixed _ => exact Nat.le_refl 0

/-- The fee under the fixed rule `fixed f` is `f` for every number of logical actions. -/
@[simp]
theorem fee_fixed (f n : Nat) : (fixed f).fee n = f :=
  rfl

/-- The floor of the ZIP 317 rule is its marginal fee. -/
@[simp]
theorem floor_zip317 (marginalFee graceActions : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).floor = marginalFee :=
  rfl

/-- The floor of a fixed rule is 0. -/
@[simp]
theorem floor_fixed (f : Nat) : (fixed f).floor = 0 :=
  rfl

/-- The minimum fee of the ZIP 317 rule is the marginal fee times the grace actions. -/
@[simp]
theorem minimumFee_zip317 (marginalFee graceActions : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).minimumFee = marginalFee * graceActions :=
  rfl

/-- The minimum fee of the fixed rule `fixed f` is `f`. -/
@[simp]
theorem minimumFee_fixed (f : Nat) : (fixed f).minimumFee = f :=
  rfl

/-- Below the grace actions. If `n` is at most the grace actions `graceActions`, then the
fee under the ZIP 317 rule for `n` logical actions is `marginalFee * graceActions`. -/
theorem fee_zip317_of_le_graceActions {n graceActions : Nat} (h : n ≤ graceActions)
    (marginalFee : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).fee n = marginalFee * graceActions := by
  rw [fee_zip317, Nat.max_eq_left h]

/-- From the grace actions. If the grace actions `graceActions` are at most `n`, then the
fee under the ZIP 317 rule for `n` logical actions is `marginalFee * n`. -/
theorem fee_zip317_of_graceActions_le {n graceActions : Nat} (h : graceActions ≤ n)
    (marginalFee : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).fee n = marginalFee * n := by
  rw [fee_zip317, Nat.max_eq_right h]

/-! ### The fee does not fall when the logical actions grow -/

/-- The fee under a rule does not fall when the logical actions grow. If `n ≤ n'`, then
the fee for `n` logical actions is at most the fee for `n'` logical actions. -/
theorem fee_le_fee {n n' : Nat} (h : n ≤ n') (rule : FeeRule) : rule.fee n ≤ rule.fee n' := by
  cases rule with
  | zip317 marginalFee graceActions _ =>
    have hmax : max graceActions n ≤ max graceActions n' := by omega
    exact Nat.mul_le_mul_left marginalFee hmax
  | fixed f => exact Nat.le_refl f

/-- The ZIP 317 fee with a positive marginal fee stays the same exactly when the logical actions
stay the same or stay within the grace actions. Let `0 < marginalFee` and `n ≤ n'`. Then the fee
for `n'` logical actions equals the fee for `n` logical actions exactly when `n' = n` or `n'` is at
most the grace actions. -/
theorem fee_zip317_eq_iff {marginalFee n n' : Nat} (hpos : 0 < marginalFee) (hle : n ≤ n')
    (graceActions : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).fee n' = (zip317 marginalFee graceActions rates).fee n ↔
      n' = n ∨ n' ≤ graceActions := by
  rw [fee_zip317, fee_zip317]
  constructor
  · intro h
    have hmax : max graceActions n' = max graceActions n := Nat.eq_of_mul_eq_mul_left hpos h
    omega
  · intro h
    have hmax : max graceActions n' = max graceActions n := by omega
    rw [hmax]

/-! ### More logical actions cost at most the floor each -/

/-- With `k` more logical actions, the fee is at most the fee before plus `k` times the
floor. For every rule and all `n` and `k`, the fee for `n + k` logical actions is at most
the fee for `n` logical actions plus `k * rule.floor`. -/
theorem fee_add_le (rule : FeeRule) (n k : Nat) :
    rule.fee (n + k) ≤ rule.fee n + k * rule.floor := by
  cases rule with
  | zip317 marginalFee graceActions _ =>
    have hmax : max graceActions (n + k) ≤ max graceActions n + k := by omega
    have hmul : marginalFee * max graceActions (n + k) ≤
        marginalFee * (max graceActions n + k) :=
      Nat.mul_le_mul_left marginalFee hmax
    rw [Nat.mul_add, Nat.mul_comm marginalFee k] at hmul
    rw [fee_zip317, fee_zip317, floor_zip317]
    exact hmul
  | fixed f =>
    rw [fee_fixed, fee_fixed, floor_fixed, Nat.mul_zero, Nat.add_zero]
    exact Nat.le_refl f

/-- With at most `k` more logical actions, the fee is at most the fee before plus `k`
times the floor. If `n' ≤ n + k`, then the fee for `n'` logical actions is at most the fee
for `n` logical actions plus `k * rule.floor`. -/
theorem fee_le_add_floor {n n' k : Nat} (h : n' ≤ n + k) (rule : FeeRule) :
    rule.fee n' ≤ rule.fee n + k * rule.floor :=
  Nat.le_trans (fee_le_fee h rule) (fee_add_le rule n k)

/-- With one more logical action, the fee is at most the fee before plus the floor. For
every rule and every `n`, the fee for `n + 1` logical actions is at most the fee for `n`
logical actions plus `rule.floor`. The bound holds also below the grace actions, where the
fee does not change, and for a marginal fee of 0. -/
theorem fee_succ_le (rule : FeeRule) (n : Nat) : rule.fee (n + 1) ≤ rule.fee n + rule.floor := by
  have h := fee_add_le rule n 1
  rw [Nat.one_mul] at h
  exact h

/-- For some number of logical actions, the fee for one more logical action is the fee
before plus exactly the floor. For every rule, some `n` has
`rule.fee (n + 1) = rule.fee n + rule.floor`. For the ZIP 317 rule, `n` is the number of
grace actions. -/
theorem exists_fee_succ_eq (rule : FeeRule) :
    ∃ n, rule.fee (n + 1) = rule.fee n + rule.floor := by
  cases rule with
  | zip317 marginalFee graceActions _ =>
    refine ⟨graceActions, ?_⟩
    rw [fee_zip317_of_graceActions_le (Nat.le_succ graceActions),
      fee_zip317_of_graceActions_le (Nat.le_refl graceActions), floor_zip317, Nat.mul_succ]
  | fixed f => exact ⟨0, rfl⟩

/-- For every number `b` less than the floor, the difference between the fee for `n + 1`
and the fee for `n` logical actions exceeds `b` for some `n`. In the form of the
statement: if `rule.fee (n + 1) ≤ rule.fee n + b` for every `n`, then `rule.floor ≤ b`. -/
theorem floor_le_of_fee_succ_le {rule : FeeRule} {b : Nat}
    (h : ∀ n, rule.fee (n + 1) ≤ rule.fee n + b) : rule.floor ≤ b := by
  obtain ⟨n, hn⟩ := exists_fee_succ_eq rule
  have hb := h n
  omega

/-! ### The minimum fee -/

/-- The minimum fee is at most the fee for every number of logical actions `n`. -/
theorem minimumFee_le_fee (rule : FeeRule) (n : Nat) : rule.minimumFee ≤ rule.fee n := by
  cases rule with
  | zip317 marginalFee graceActions _ =>
    have hmax : graceActions ≤ max graceActions n := Nat.le_max_left graceActions n
    exact Nat.mul_le_mul_left marginalFee hmax
  | fixed f => exact Nat.le_refl f

/-- The minimum fee is the fee for 0 logical actions. -/
theorem fee_zero (rule : FeeRule) : rule.fee 0 = rule.minimumFee := by
  cases rule with
  | zip317 marginalFee graceActions _ => rw [fee_zip317, Nat.max_zero, minimumFee_zip317]
  | fixed f => rfl

/-- The cap on a surplus that the wallet adds to the fee, for the ZIP 317 rule with the
marginal fee `marginalFee` and the grace actions `graceActions`, is
`dustToFeeCapMinimumFees * (marginalFee * graceActions)`. -/
theorem maxSurplusToFee_zip317 (marginalFee graceActions : Nat) (rates : TransparentRates) :
    (zip317 marginalFee graceActions rates).maxSurplusToFee =
      dustToFeeCapMinimumFees * (marginalFee * graceActions) :=
  rfl

/-- For the standard ZIP 317 rule with the marginal fee `marginalFee`, the minimum fee is
`marginalFee * zip317GraceActions`. -/
theorem minimumFee_standard (marginalFee : Nat) (rates : TransparentRates) :
    (standard marginalFee rates).minimumFee = marginalFee * zip317GraceActions :=
  rfl

/-- For the standard ZIP 317 rule with the marginal fee `marginalFee`, the cap on a
surplus that the wallet adds to the fee is
`dustToFeeCapMinimumFees * (marginalFee * zip317GraceActions)`. -/
theorem maxSurplusToFee_standard (marginalFee : Nat) (rates : TransparentRates) :
    (standard marginalFee rates).maxSurplusToFee =
      dustToFeeCapMinimumFees * (marginalFee * zip317GraceActions) :=
  rfl

/-! ### The fixed rule -/

/-- Under a fixed rule, the fee does not depend on the logical actions: for all `n` and
`n'`, the fee for `n` logical actions equals the fee for `n'` logical actions. -/
theorem fee_fixed_eq (f n n' : Nat) : (fixed f).fee n = (fixed f).fee n' :=
  rfl

end FeeRule

end InputSelection
