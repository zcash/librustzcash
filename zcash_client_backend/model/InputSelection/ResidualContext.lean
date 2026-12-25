import InputSelection.Limits
import InputSelection.ModeFeeContext

/-!
# The residual of a candidate, with its limits

A request can have one output that has what is left of the inputs. The residual of a candidate is
the value of that output: the sum of the input totals, less a fixed value, less the mode fee. The
fixed value is that of everything else that the transaction pays. This module defines a bound on the
spend counts (`PathBound`), and the values from which the wallet computes the layout, the mode fee
and the residual of a candidate (`ResidualContext`). In a residual context, the change mode is the
same for all candidates. An all-funds request has a residual context (module `AllFundsRequest`).

The module also defines, for a residual context:

* the layout and the mode fee for spend counts (`ResidualContext.layoutOf`,
  `ResidualContext.modeFee`, `ResidualContext.modeFee?`);
* whether spend counts are within the limits and the bound (`ResidualContext.withinLimits`). Smaller
  spend counts are within the limits when greater ones are (`ResidualContext.withinLimits_of_le`);
* the residual of a candidate as an integer, which can be less than 0
  (`ResidualContext.residualOf`). With one more input worth more than the floor of its class, the
  residual is greater (`ResidualContext.residualOf_lt_of_addsInput`). With more value and the same
  spend counts, it is at least as great (`ResidualContext.residualOf_le_of_totalsLe`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-! ## The bound of a request on the spend counts -/

/-- A bound on the spend counts of all input classes together. If spend counts satisfy the bound,
then all spend counts that are at most those in every input class satisfy it. -/
structure PathBound where
  /-- Whether spend counts satisfy the bound. -/
  holds : SpendCounts → Bool
  /-- Spend counts satisfy the bound when they are at most, in every input class, spend counts that
  satisfy it. -/
  mono : ∀ counts counts' : SpendCounts, (∀ k, counts k ≤ counts' k) → holds counts' = true →
    holds counts = true

namespace PathBound

/-- The bound that all spend counts satisfy: that of a send-max and of a shielding. -/
def unbounded : PathBound where
  holds := fun _ => true
  mono := fun _ _ _ _ => rfl

/-- The bound of a coinbase shielding. The argument `limit` is the count of the caller. Spend
counts satisfy the bound when they have at most `limit` inputs in the input classes with coinbase
outputs, in all these classes together. -/
def coinbaseInputs (limit : Nat) : PathBound where
  holds := fun counts =>
    decide (((InputClass.all.filter InputClass.isCoinbase).map counts).sum ≤ limit)
  mono := fun _ _ hle h => decide_eq_true
    (Nat.le_trans (ListSum.sum_map_le_sum_map hle _) (of_decide_eq_true h))

end PathBound

/-! ## Residual contexts -/

/-- The values from which the wallet computes the layout, the mode fee and the residual of a
candidate, and with which it tests the limits. They are the same for all candidates. -/
structure ResidualContext where
  /-- The layout context. -/
  layout : LayoutContext
  /-- The fee rule. -/
  feeRule : FeeRule
  /-- The limits that the wallet applies. -/
  limits : Limits
  /-- The context of the rules, with the payouts and the closure states of the layout. An output
  that has the residual can be one of the payouts, at any value. The layout and the mode fee do not
  depend on that value. -/
  rules : RuleContext
  /-- The change mode of every candidate. -/
  mode : ChangeMode
  /-- The bound on the spend counts. -/
  pathBound : PathBound
  /-- The value in zatoshis that the residual does not have, apart from the mode fee: that of
  everything else that the transaction pays, such as the other payouts. -/
  deducted : Nat

namespace ResidualContext

/-! ## The layout, the mode fee and the limits -/

/-- The layout of a transaction. The argument `s` is the residual context, and `counts` is the spend
counts. The result is the layout in the change mode of `s`. -/
def layoutOf (s : ResidualContext) (counts : SpendCounts) : TransactionLayout :=
  s.layout.layout s.rules s.mode counts

/-- The mode fee as a natural number. The argument `s` is the residual context, and `counts` is the
spend counts. The result is the fee under the fee rule of `s` for `s.layoutOf counts`. -/
def modeFee (s : ResidualContext) (counts : SpendCounts) : Nat :=
  s.layout.modeFeeUnder s.feeRule s.rules s.mode counts

/-- The checked mode fee. The argument `s` is the residual context, and `counts` is the spend
counts. The result is `none` when the mode fee exceeds `MAX_MONEY`. -/
def modeFee? (s : ResidualContext) (counts : SpendCounts) : Option Zatoshis :=
  s.layout.modeFeeUnder? s.feeRule s.rules s.mode counts

/-- Whether spend counts are within the limits. The argument `s` is the residual context, and
`counts` is the spend counts. The result is `true` when the layout is within the limits, and the
spend counts satisfy the bound of `s`. No fee has a part in the test. -/
def withinLimits (s : ResidualContext) (counts : SpendCounts) : Bool :=
  decide (s.limits.WithinLimits s.layout (s.layoutOf counts)) && s.pathBound.holds counts

/-- Spend counts are within the limits of a residual context exactly when the layout is within the
limits and the spend counts satisfy the bound. -/
theorem withinLimits_eq_true_iff (s : ResidualContext) (counts : SpendCounts) :
    s.withinLimits counts = true ↔
      s.limits.WithinLimits s.layout (s.layoutOf counts) ∧ s.pathBound.holds counts = true := by
  rw [withinLimits, Bool.and_eq_true, decide_eq_true_iff]

/-- Smaller spend counts are within the limits when greater ones are. The size estimate satisfies
`LayoutContext.EstimateMonotone`, and `counts` is at most `counts'` in every input class. -/
theorem withinLimits_of_le {s : ResidualContext} (hmono : s.layout.EstimateMonotone)
    {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ counts' k)
    (h : s.withinLimits counts' = true) : s.withinLimits counts = true := by
  rw [withinLimits_eq_true_iff] at h ⊢
  exact ⟨Decidable.byContradiction fun hbreak =>
    Limits.not_withinLimits_of_counts_le hmono hbreak hle h.1, s.pathBound.mono _ _ hle h.2⟩

/-! ## The residual -/

/-- The residual of a candidate. The argument `s` is the residual context, and `c` is the candidate.
The result is the sum of the input totals, less `s.deducted`, less the mode fee. It is an integer,
and can be less than 0. -/
def residualOf (s : ResidualContext) (c : Candidate) : Int :=
  (sumClasses c.totals : Int) - (s.deducted + s.modeFee c.counts : Nat)

/-- One more input. Let `c.AddsInput c' k v` hold. If the input class `k` is the notes of a value
pool, let `0 < c.counts k`. Let the input be worth more than the floor of its class. Then the
residual of `c'` is greater than the residual of `c`, also when both are less than 0. For a
transparent input class, the input can be the first of the class. -/
theorem residualOf_lt_of_addsInput (s : ResidualContext) {c c' : Candidate} {k : InputClass}
    {v : Nat} (hadd : c.AddsInput c' k v) (hpos : k.pool?.isSome → 0 < c.counts k)
    (hv : s.layout.classFloor s.feeRule k < v) : s.residualOf c < s.residualOf c' := by
  have h := sumClasses_add_modeFeeUnder_add_le_of_addInput hadd hpos s.layout s.feeRule s.rules
    s.mode
  unfold residualOf modeFee
  omega

/-- More value with the same spend counts. If `c.TotalsLe c'`, then the residual of `c` is at most
the residual of `c'`. -/
theorem residualOf_le_of_totalsLe (s : ResidualContext) {c c' : Candidate} (h : c.TotalsLe c') :
    s.residualOf c ≤ s.residualOf c' := by
  have hsum := sumClasses_le_sumClasses h.totals_le
  unfold residualOf
  rw [h.counts_eq]
  omega

end ResidualContext

end InputSelection
