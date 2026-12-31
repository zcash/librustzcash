import InputSelection.ModeFeeContext
import InputSelection.Cap

/-!
# Candidates with more value

This module holds the theorems about a candidate `c'` with more value than a candidate `c`:
`c.TotalsLe c'`. The two candidates have the same spend counts, and each input total of `c'` is at
least the input total of `c` in the same input class, also in a transparent input class.

* The rules for `c'`: rule V3 holds for `c'` exactly when rule V3 holds for `c`; rule V1 holds for
  `c'` when the surplus of `c` is at least the change threshold; and rule V2 holds for `c'` when
  rule V2 holds for `c` (`ruleV2Holds_of_totals_le`).
* A sufficient candidate stays sufficient with more value (`sufficient_of_totals_le`). Candidates
  with the same spend counts are within the limits together
  (`sufficient_and_withinLimits_iff_of_totals_le`).

A change mode with a change output (`ChangeMode.HasChangeOutput`) is a lower-bound mode. The name is
for the property that these theorems prove, for candidates whose spend counts and input totals
agree: for given spend counts, the input totals of a sufficient candidate have a lower bound, and no
upper bound other than `MAX_MONEY`. A change mode with a sufficient candidate has a change output
(`Sufficient.hasChangeOutput`), so the theorems have no hypothesis on the change mode.

The closure states make no difference, because of rule V2. Take a value pool in the first stage of
closure.

* The change goes to it. When rule V2 holds, the transaction has no input from outside that value
  pool, the payments there are worth less than the spends there, and a positive value leaves the
  transaction apart from these payments, for a positive input total of that value pool
  (`ruleV2At_form2_sub_iff`). All three stay true with more value.
* The change does not go to it. When it holds a payment and the transaction has an input from
  outside it, rule V2 fails for all input totals. Otherwise, the condition of rule V2 is a lower
  bound on the input total of that value pool, or holds for all input totals.

Without a change output, no candidate is sufficient, and the wallet admits no greater surplus than
the cap, so more value can make an admissible candidate inadmissible.

Three properties are also hypotheses of the theorems, of each theorem those that it needs. The spend
counts and the input totals of `c` agree. The spend counts and the input totals of `c'` agree, so
each input class with the spend count 0 has the input total 0 in `c'`. The sum of the input totals
of `c'` is at most `MAX_MONEY`.

The model represents a candidate by its spend counts and its input totals, without notes.
The facts about the most valuable notes that these theorems take as hypotheses are proved
in the module `InputSelection.MostValuable`, in `MostValuableArrangement.dominance`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rules V3 and V1 with more value -/

/-- Rule V3 depends on a candidate only through its source summary. If
`c.sourceSummary = c'.sourceSummary`, then rule V3 holds for `c` exactly when rule V3 holds for
`c'`. -/
theorem ruleV3_iff_of_sourceSummary_eq {c c' : Candidate}
    (h : c.sourceSummary = c'.sourceSummary)
    (ctx : RuleContext) (m : ChangeMode) : RuleV3 ctx c m ↔ RuleV3 ctx c' m := by
  unfold RuleV3
  rw [h]

/-- Rule V3 depends on a candidate only through its spend counts. If
`c.counts = c'.counts`, then rule V3 holds for `c` exactly when rule V3 holds for `c'`,
whatever the input totals of `c` and `c'`. -/
theorem ruleV3_iff_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts)
    (ctx : RuleContext) (m : ChangeMode) : RuleV3 ctx c m ↔ RuleV3 ctx c' m :=
  ruleV3_iff_of_sourceSummary_eq (Candidate.sourceSummary_eq_of_counts_eq h) ctx m

/-- The change threshold with more value. Let `c.TotalsLe c'` hold. If the surplus of `c`
is at least the change threshold of `m`, then the surplus of `c'` is at least the change
threshold of `m`. -/
theorem meetsThreshold_of_totals_le {ctx : RuleContext} {c c' : Candidate}
    {m : ChangeMode} (hle : c.TotalsLe c')
    (hthreshold : m.MeetsThreshold ctx.settings (ctx.surplus c m)) :
    m.MeetsThreshold ctx.settings (ctx.surplus c' m) :=
  hthreshold.mono (RuleContext.surplus_le_of_totals_le hle.counts_eq hle.totals_le ctx m)

/-- Rule V1 with more value, above the change threshold. Let `c.TotalsLe c'` hold. If the
surplus of `c` is at least the change threshold of `m`, then rule V1 holds at the surplus
of `c'`. -/
theorem ruleV1Holds_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hle : c.TotalsLe c')
    (hthreshold : m.MeetsThreshold ctx.settings (ctx.surplus c m)) :
    ctx.RuleV1Holds c' m :=
  (meetsThreshold_of_totals_le hle hthreshold).ruleV1Admits _ _

/-! ## Rule V2 with more value -/

/-- Form 1 with more value. Let `x` be a value pool in the first stage of closure, and let the
change not go to `x`. Let the spend counts `n'` have no input from outside `x` if the spend counts
`n` have none, and let `t (.notes x) ≤ t' (.notes x)`. If rule V2 holds for `x` with the spend
counts `n`, the input totals `t` and the surplus `r`, then rule V2 holds for `x` with the spend
counts `n'`, the input totals `t'` and the surplus `r'`. The surplus and the other input totals are
arbitrary. -/
theorem ruleV2At_form1_of_totals_le {closures : PoolClosures} {n n' : SpendCounts}
    {t t' : InputTotals} {po : Payouts} {dest : ChangeDestination} {r r' : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest ≠ some x)
    (houtside : sumClassesExcept n (.notes x) = 0 → sumClassesExcept n' (.notes x) = 0)
    (ht : t (.notes x) ≤ t' (.notes x))
    (h : RuleV2At closures n t po dest r x) : RuleV2At closures n' t' po dest r' x := by
  rw [ruleV2At_form1_iff hx hdest] at h ⊢
  omega

/-- Form 2 with more value. Let `x` be a value pool in the first stage of closure with
`0 < t (.notes x)`, and let the change go to `x`. Let `t k = 0` for every input class `k` with
`n k = 0`, and `t' k = 0` for every `k` with `n' k = 0`. Let the spend counts `n'` have no input
from outside `x` if the spend counts `n` have none, and let `t (.notes x) ≤ t' (.notes x)` and
`fee ≤ fee'`. If rule V2 holds for `x` with `n`, `t` and the surplus
`sumClasses t - (po.total + fee)`, then rule V2 holds for `x` with `n'`, `t'` and the surplus
`sumClasses t' - (po.total + fee')`. The surplus is a natural number, 0 when the input totals sum to
less than the payouts plus the fee. -/
theorem ruleV2At_form2_of_totals_le {closures : PoolClosures} {n n' : SpendCounts}
    {t t' : InputTotals} {po : Payouts} {dest : ChangeDestination} {fee fee' : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest = some x) (hsource : 0 < t (.notes x))
    (hzero : ∀ k, n k = 0 → t k = 0) (hzero' : ∀ k, n' k = 0 → t' k = 0)
    (houtside : sumClassesExcept n (.notes x) = 0 → sumClassesExcept n' (.notes x) = 0)
    (ht : t (.notes x) ≤ t' (.notes x)) (hfee : fee ≤ fee')
    (h : RuleV2At closures n t po dest (sumClasses t - (po.total + fee)) x) :
    RuleV2At closures n' t' po dest (sumClasses t' - (po.total + fee')) x := by
  have hpay := po.outflowExcept_add_paymentValue fee x
  have hpay' := po.outflowExcept_add_paymentValue fee' x
  rw [ruleV2At_form2_sub_iff hx hdest hsource hzero] at h
  rw [ruleV2At_form2_sub_iff hx hdest (Nat.lt_of_lt_of_le hsource ht) hzero']
  omega

/-- Rule V2 for one value pool that is not in the first stage of closure, with other
spend counts, input totals and surplus. Let the value pool `y` not be in the first stage of
closure, and let `n' (.notes y) = 0` whenever `n (.notes y) = 0`. If rule V2 holds for `y` with
the spend counts `n`, the input totals `t` and the surplus `r`, then rule V2 holds for `y` with the
spend counts `n'`, the input totals `t'` and the surplus `r'`. -/
theorem ruleV2At_of_ne_firstStage {closures : PoolClosures} {n n' : SpendCounts}
    {t t' : InputTotals} {po : Payouts} {dest : ChangeDestination} {r r' : Nat} {y : Pool}
    (hstate : closures y ≠ .firstStage) (hcount : n (.notes y) = 0 → n' (.notes y) = 0)
    (h : RuleV2At closures n t po dest r y) : RuleV2At closures n' t' po dest r' y := by
  cases hs : closures y with
  | notClosed =>
    unfold RuleV2At
    rw [hs]
    trivial
  | firstStage => exact absurd hs hstate
  | secondStage =>
    exact (ruleV2At_secondStage_iff hs).mpr ((ruleV2At_secondStage_iff hs).mp h)
  | notActive =>
    obtain ⟨hn, hq, hne⟩ := (ruleV2At_notActive_iff hs).mp h
    exact (ruleV2At_notActive_iff hs).mpr ⟨hcount hn, hq, hne⟩

/-- Rule V2 with more value. Let the spend counts and the input totals of `c` agree. Let
`c.TotalsLe c'` hold, and let the spend counts and the input totals of `c'` agree. If rule V2 holds
for `c` in `m`, then rule V2 holds for `c'` in `m`. The change mode `m` can have a change output or
none, and `c` and `c'` can have transparent inputs. The context need not satisfy `ctx.Guarantees`,
the source value pools of `c` need not be usable, and the theorem has no hypothesis on rules V3 and
V0. When rule V0 fails for a candidate, rule V2 in this statement is at the surplus 0. -/
theorem ruleV2Holds_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hle : c.TotalsLe c') (hagree' : c'.CountsAgree)
    (hv2 : ctx.RuleV2Holds c m) : ctx.RuleV2Holds c' m := by
  have hc := hle.counts_eq
  intro y
  have hy : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) y := hv2 y
  show RuleV2At ctx.closures c'.counts c'.totals ctx.payouts m.destination
    (ctx.surplus c' m) y
  by_cases hstate : ctx.closures y = .firstStage
  · by_cases hd : changePool m.destination = some y
    · by_cases hpos : 0 < c.totals (.notes y)
      · exact ruleV2At_form2_of_totals_le hstate hd hpos (fun k => (hagree k).mp)
          (fun k => (hagree' k).mp) (fun h => by rw [← hc]; exact h) (hle.totals_le (.notes y))
          (Nat.le_of_eq (by rw [hc])) hy
      · have houtside := (sumClassesExcept_eq_zero_iff ..).mp
          (sumClassesExcept_counts_eq_zero_of_ruleV2At hstate hd hy)
        have hzero : ∀ k, c.counts k = 0 := by
          intro k
          by_cases hk : k = .notes y
          · rw [hk]
            exact (hagree (.notes y)).mpr (by omega)
          · exact houtside k hk
        have htot : c'.totals = c.totals := funext fun k => by
          rw [(hagree k).mp (hzero k), (hagree' k).mp (by rw [← hc]; exact hzero k)]
        have hsurplus : ctx.surplus c' m = ctx.surplus c m := by
          unfold RuleContext.surplus
          rw [htot, ← hc]
        rw [hsurplus, htot, ← hc]
        exact hy
    · exact ruleV2At_form1_of_totals_le hstate hd (fun h => by rw [← hc]; exact h)
        (hle.totals_le (.notes y)) hy
  · refine ruleV2At_of_ne_firstStage hstate (fun hn => ?_) hy
    rw [← hc]
    exact hn

/-! ## A sufficient candidate stays sufficient with more value -/

/-- A sufficient candidate stays sufficient with more value.

Hypotheses: the spend counts and the input totals of `c` agree. The candidate `c'` satisfies
`c.TotalsLe c'`: it has the spend counts of `c`, and each of its input totals is at least the input
total of `c` in the same input class. The spend counts and the input totals of `c'` agree, and the
sum of the input totals of `c'` is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`.

The context need not satisfy `ctx.Guarantees`, and the source value pools of `c` need not be usable.
The theorem has no hypothesis on rule V3. Rule V3 holds for `c`, because `c` is admissible, and rule
V3 depends only on the spend counts. The theorem has no hypothesis on the change mode either: `m`
has a change output, because `c` is sufficient in it. -/
theorem sufficient_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hle : c.TotalsLe c') (hagree' : c'.CountsAgree)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY) (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  { admissible :=
      { v3 := (ruleV3_iff_of_counts_eq hle.counts_eq ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_totals_le hle.counts_eq hle.totals_le ha.v0
        v2 := ruleV2Holds_of_totals_le hagree hle hagree' ha.v2
        v1 := ruleV1Holds_of_totals_le hle h.meetsThreshold }
    meetsThreshold := meetsThreshold_of_totals_le hle h.meetsThreshold }

/-! ## Candidates with the same spend counts have the same layout -/

/-- Two candidates with the same spend counts are within the limits together. If
`c.counts = c'.counts`, then the layout for `c'.counts` is within the limits exactly when
the layout for `c.counts` is within the limits. -/
theorem Limits.withinLimits_layout_iff_of_counts_eq {c c' : Candidate}
    (h : c.counts = c'.counts) (limits : Limits) (lctx : LayoutContext) (ctx : RuleContext)
    (m : ChangeMode) :
    limits.WithinLimits lctx (lctx.layout ctx m c'.counts) ↔
      limits.WithinLimits lctx (lctx.layout ctx m c.counts) := by
  rw [h]

/-- A sufficient candidate stays sufficient with more value, and candidates with the same
spend counts are within the limits together. The hypotheses are those of
`sufficient_of_totals_le`. The conclusion is that `c'` is sufficient in `m`, and that the
layout of `c'` is within the limits exactly when the layout of `c` is within the
limits. -/
theorem sufficient_and_withinLimits_iff_of_totals_le {ctx : RuleContext} {c c' : Candidate}
    {m : ChangeMode} (hagree : c.CountsAgree) (hle : c.TotalsLe c') (hagree' : c'.CountsAgree)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY) (h : Sufficient ctx c m) (limits : Limits)
    (lctx : LayoutContext) :
    Sufficient ctx c' m ∧
      (limits.WithinLimits lctx (lctx.layout ctx m c'.counts) ↔
        limits.WithinLimits lctx (lctx.layout ctx m c.counts)) :=
  ⟨sufficient_of_totals_le hagree hle hagree' hmax' h,
    Limits.withinLimits_layout_iff_of_counts_eq hle.counts_eq limits lctx ctx m⟩

end InputSelection
