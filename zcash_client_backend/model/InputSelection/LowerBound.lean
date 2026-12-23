import InputSelection.ModeFeeContext
import InputSelection.Limits

/-!
# Lower-bound modes, and candidates with more value

A change mode is a lower-bound mode on a set of source value pools unless two conditions hold:
the change goes to a value pool in the first stage of closure, and some other value pool is in
the set (`LowerBoundModeOn`). A change mode is a lower-bound mode for a candidate when it is a
lower-bound mode on the source value pools of the candidate (`LowerBoundMode`, with its form in
terms of the spend counts `lowerBoundMode_iff`). In a lower-bound mode, rule V2 has two
cases for a value pool in the first stage of closure. For such a value pool that does not
receive the change, the condition of rule V2 is a lower bound on the input total of that
value pool. For such a value pool that receives the change and is the only source value
pool, the condition does not depend on the input totals, when the spend counts and the
input totals agree.

The module holds these theorems:

* each rule for a candidate with more value and the same spend counts: rule V3, rule V1
  above the change threshold, and rule V2 in a lower-bound mode;
* a sufficient candidate stays sufficient with more value, in a lower-bound mode
  (`sufficient_of_totals_le`);
* a sufficient candidate stays sufficient with more value, and candidates with the same
  spend counts are within the limits together
  (`sufficient_and_withinLimits_iff_of_totals_le`);
* a sufficient candidate stays sufficient with one more note in a source value pool, in a
  lower-bound mode and under a fee rule (`sufficient_of_addNote`);
* an admissible candidate stays admissible with more value when every admissible
  candidate in the change mode is sufficient (`admissible_of_totals_le`);
* a lower-bound mode stays a lower-bound mode for a candidate with spend counts that are no
  greater (`LowerBoundMode.of_counts_le`).

In this module, a candidate `c'` with more value than a candidate `c` satisfies
`c.TotalsLe c'`: the two candidates have the same spend counts, and each input total of
`c'` is at least the input total of `c` in the same input class. The theorems also take
two properties of `c'` alone as hypotheses. The spend counts and the input totals of `c'`
agree, so each input class with the spend count 0 has the input total 0 in `c'`.
The sum of the input totals of `c'` is at most `MAX_MONEY`.

The model represents a candidate by its spend counts and its input totals, without notes.
The facts about the most valuable notes that these theorems take as hypotheses are proved
in the module `InputSelection.MostValuable`, in `MostValuableArrangement.dominance`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Lower-bound modes -/

/-- A lower-bound mode on a set of source value pools. The argument `closures` is the closure
states, `U` is the set of source value pools, and `m` is the change mode. A change mode is a
lower-bound mode on `U` unless the change goes to a value pool in the first stage of closure and
some other value pool is in `U`. The proposition is that, for every value pool `x` in the first
stage of closure under `closures` that the change of `m` goes to, every value pool `y` other than
`x` is not in `U`: `U y = false`. -/
def LowerBoundModeOn (closures : PoolClosures) (U : PoolSet) (m : ChangeMode) : Prop :=
  ∀ x, changePool m.destination = some x → closures x = .firstStage →
    ∀ y, y ≠ x → U y = false

/-- `LowerBoundModeOn` is decidable. -/
instance (closures : PoolClosures) (U : PoolSet) (m : ChangeMode) :
    Decidable (LowerBoundModeOn closures U m) :=
  inferInstanceAs (Decidable (∀ x, changePool m.destination = some x →
    closures x = .firstStage → ∀ y, y ≠ x → U y = false))

/-- A lower-bound mode. The argument `ctx` is the context, `c` is the candidate, and `m` is
the change mode. A change mode is a lower-bound mode for a candidate unless the change goes
to a value pool in the first stage of closure and some other value pool is a source value
pool of the candidate. The proposition is `LowerBoundModeOn ctx.closures c.sources m`: for
every value pool `x` in the first stage of closure that the change of `m` goes to, every
value pool `y` other than `x` is not a source value pool of `c`. In terms of the spend
counts, `c.counts (.notes y) = 0` (`lowerBoundMode_iff`).

A change mode whose change goes to a value pool that is not in the first stage of closure
is a lower-bound mode for every candidate. Let `ctx.Guarantees` hold, and let rule V3 hold
for `c` in `m`. Then the change goes to a value pool in the first stage of closure only if
that value pool is a source value pool of `c`. Under these two conditions, `m` is not a
lower-bound mode for `c` exactly when rule V2 has its third form for `c` in `m`: the change
goes to a source value pool in the first stage of closure, and `c` has another source value
pool. The definition also covers change modes that rule V3 excludes. If the change goes to
a value pool in the first stage of closure that is not a source value pool, and another
value pool is a source value pool, then `m` is not a lower-bound mode. Every change mode of
this model has shielded change outputs. -/
def LowerBoundMode (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  LowerBoundModeOn ctx.closures c.sources m

/-- The lower-bound mode is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (LowerBoundMode ctx c m) :=
  inferInstanceAs (Decidable (LowerBoundModeOn ctx.closures c.sources m))

/-- A change mode is a lower-bound mode for a candidate exactly when, for every value pool `x`
in the first stage of closure that the change of `m` goes to, every value pool `y` other than
`x` has the spend count 0: `c.counts (.notes y) = 0`. -/
theorem lowerBoundMode_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    LowerBoundMode ctx c m ↔
      ∀ x, changePool m.destination = some x → ctx.closures x = .firstStage →
        ∀ y, y ≠ x → c.counts (.notes y) = 0 := by
  have hzero : ∀ y, c.sources y = false ↔ c.counts (.notes y) = 0 := by
    intro y
    rw [← Bool.not_eq_true, Candidate.sources_eq_true_iff]
    omega
  constructor
  · intro h x hdest hx y hy
    exact (hzero y).mp (h x hdest hx y hy)
  · intro h x hdest hx y hy
    exact (hzero y).mpr (h x hdest hx y hy)

/-- A change mode is not a lower-bound mode for a candidate exactly when the change goes to
a value pool `x` in the first stage of closure, and some value pool `y` other than `x` has
a positive spend count: `0 < c.counts (.notes y)`. -/
theorem not_lowerBoundMode_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ¬ LowerBoundMode ctx c m ↔
      ∃ x, changePool m.destination = some x ∧ ctx.closures x = .firstStage ∧
        ∃ y, y ≠ x ∧ 0 < c.counts (.notes y) := by
  rw [lowerBoundMode_iff]
  constructor
  · intro h
    apply Decidable.byContradiction
    intro hnone
    apply h
    intro x hdest hx y hy
    by_cases hpos : 0 < c.counts (.notes y)
    · exact (hnone ⟨x, hdest, hx, y, hy, hpos⟩).elim
    · omega
  · intro ⟨x, hdest, hx, y, hy, hpos⟩ h
    have hzero := h x hdest hx y hy
    omega

/-- The lower-bound mode depends on a candidate only through its source value pools. If
`c.sources = c'.sources`, then `m` is a lower-bound mode for `c` exactly when `m` is a
lower-bound mode for `c'`. -/
theorem lowerBoundMode_iff_of_sources_eq {c c' : Candidate} (h : c.sources = c'.sources)
    (ctx : RuleContext) (m : ChangeMode) :
    LowerBoundMode ctx c m ↔ LowerBoundMode ctx c' m := by
  unfold LowerBoundMode
  rw [h]

/-- The lower-bound mode depends on a candidate only through its spend counts. If
`c.counts = c'.counts`, then `m` is a lower-bound mode for `c` exactly when `m` is a
lower-bound mode for `c'`. -/
theorem lowerBoundMode_iff_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts)
    (ctx : RuleContext) (m : ChangeMode) :
    LowerBoundMode ctx c m ↔ LowerBoundMode ctx c' m :=
  lowerBoundMode_iff_of_sources_eq (Candidate.sources_eq_of_counts_eq h) ctx m

/-- With spend counts that are no greater, `m` stays a lower-bound mode. Let `m` be a lower-bound
mode for `c`, and let `c'.counts j ≤ c.counts j` for every input class `j`. Then `m` is a
lower-bound mode for `c'`. -/
theorem LowerBoundMode.of_counts_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (h : LowerBoundMode ctx c m) (hle : ∀ j, c'.counts j ≤ c.counts j) :
    LowerBoundMode ctx c' m := by
  refine (lowerBoundMode_iff ctx c' m).mpr fun x hdest hx y hy => ?_
  have hzero := (lowerBoundMode_iff ctx c m).mp h x hdest hx y hy
  have hley := hle (.notes y)
  omega

/-- With one more spend in an input class with a positive spend count, `m` stays a lower-bound
mode. Let `0 < c.counts k`, and let `c'.counts = c.counts.addOne k`. Then `m` is a lower-bound mode
for `c'` exactly when `m` is a lower-bound mode for `c`. -/
theorem lowerBoundMode_iff_of_counts_eq_addOne {c c' : Candidate} {k : InputClass}
    (hpos : 0 < c.counts k) (hcounts : c'.counts = c.counts.addOne k) (ctx : RuleContext)
    (m : ChangeMode) : LowerBoundMode ctx c' m ↔ LowerBoundMode ctx c m :=
  lowerBoundMode_iff_of_sources_eq (Candidate.sources_eq_of_counts_eq_addOne hpos hcounts)
    ctx m

/-- In a lower-bound mode, the input classes other than the notes of the value pool of the change
have the input total 0 when the value pool of the change is in the first stage of closure. Let
`m` be a lower-bound mode for `c`, let the spend counts and the input totals of `c` agree,
and let the change of `m` go to the value pool `x` in the first stage of closure. Then
`sumClassesExcept c.totals (.notes x) = 0`. -/
theorem LowerBoundMode.sumClassesExcept_totals_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hlb : LowerBoundMode ctx c m) (hagree : c.CountsAgree)
    (hdest : changePool m.destination = some x) (hx : ctx.closures x = .firstStage) :
    sumClassesExcept c.totals (.notes x) = 0 :=
  sumClassesExcept_eq_zero fun j hj => by
    obtain ⟨y, rfl⟩ := InputClass.exists_eq_notes j
    exact (hagree (.notes y)).mp ((lowerBoundMode_iff ctx c m).mp hlb x hdest hx y
      fun hyx => hj (congrArg InputClass.notes hyx))

/-- In a lower-bound mode, a source value pool is the value pool of the change whenever
the change goes to a value pool in the first stage of closure. Let `m` be a lower-bound
mode for `c`, and let `x` be a source value pool of `c` (`0 < c.counts (.notes x)`). If the change
of `m` goes to the value pool `y` in the first stage of closure, then `x = y`. -/
theorem LowerBoundMode.eq_of_counts_pos {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {x : Pool} (hlb : LowerBoundMode ctx c m) (hpos : 0 < c.counts (.notes x)) :
    ∀ y, changePool m.destination = some y → ctx.closures y = .firstStage → x = y := by
  intro y hd hy
  by_cases hxy : x = y
  · exact hxy
  · have hzero := (lowerBoundMode_iff ctx c m).mp hlb y hd hy x hxy
    omega

/-! ## Rules V3 and V1 with more value -/

/-- Rule V3 depends on a candidate only through its source value pools. If
`c.sources = c'.sources`, then rule V3 holds for `c` exactly when rule V3 holds for `c'`. -/
theorem ruleV3_iff_of_sources_eq {c c' : Candidate} (h : c.sources = c'.sources)
    (ctx : RuleContext) (m : ChangeMode) : RuleV3 ctx c m ↔ RuleV3 ctx c' m := by
  unfold RuleV3
  rw [h]

/-- Rule V3 depends on a candidate only through its spend counts. If
`c.counts = c'.counts`, then rule V3 holds for `c` exactly when rule V3 holds for `c'`,
whatever the input totals of `c` and `c'`. -/
theorem ruleV3_iff_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts)
    (ctx : RuleContext) (m : ChangeMode) : RuleV3 ctx c m ↔ RuleV3 ctx c' m :=
  ruleV3_iff_of_sources_eq (Candidate.sources_eq_of_counts_eq h) ctx m

/-- The change threshold with more value. Let `c.TotalsLe c'` hold. If the surplus of `c`
is at least the change threshold of `m`, then the surplus of `c'` is at least the change
threshold of `m`. -/
theorem changeThreshold_le_surplus_of_totals_le {ctx : RuleContext} {c c' : Candidate}
    {m : ChangeMode} (hle : c.TotalsLe c')
    (hthreshold : m.changeThreshold ctx.settings.dustPolicy ≤ ctx.surplus c m) :
    m.changeThreshold ctx.settings.dustPolicy ≤ ctx.surplus c' m :=
  Nat.le_trans hthreshold (RuleContext.surplus_le_of_totals_le hle.counts_eq hle.totals_le ctx m)

/-- Rule V1 with more value, above the change threshold. Let `c.TotalsLe c'` hold. If the
surplus of `c` is at least the change threshold of `m`, then rule V1 holds at the surplus
of `c'`. -/
theorem ruleV1Admits_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hle : c.TotalsLe c')
    (hthreshold : m.changeThreshold ctx.settings.dustPolicy ≤ ctx.surplus c m) :
    m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c' m) :=
  (ChangeMode.ruleV1Admits_iff_changeThreshold _ _ _).mpr
    (Or.inl (changeThreshold_le_surplus_of_totals_le hle hthreshold))

/-! ## Rule V2 with more value -/

/-- Form 1 is a lower bound on one input total. Let `x` be a value pool in the first stage of
closure, and let the change not go to `x`. If rule V2 holds for `x` with the spend counts `n`, the
input totals `t` and the surplus `r`, and `t (.notes x) ≤ t' (.notes x)`, then rule V2 holds for `x`
with the spend counts `n'`, the input totals `t'` and the surplus `r'`. The spend counts, the
surplus and the other input totals are arbitrary. -/
theorem ruleV2At_form1_of_totals_le {closures : PoolClosures} {n n' : SpendCounts}
    {t t' : InputTotals} {po : Payouts} {dest : ChangeDestination} {r r' : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest ≠ some x)
    (ht : t (.notes x) ≤ t' (.notes x))
    (h : RuleV2At closures n t po dest r x) : RuleV2At closures n' t' po dest r' x := by
  rw [ruleV2At_form1_iff hx hdest] at h ⊢
  omega

/-- Form 2 depends only on the payouts and the fee. Let `x` be a value pool in the first
stage of closure, and let the change go to `x`. Let the input totals `t` and `t'` each have
a positive input total in the notes of `x` and the input total 0 in every other input class:
`sumClassesExcept t (.notes x) = 0` and `sumClassesExcept t' (.notes x) = 0`. Let the balance
equation hold for `t` with the surplus `r`, and for `t'` with the surplus `r'`, both with the same
fee `fee`. Then rule V2 holds for `x` with `t` and `r` exactly when rule V2 holds for `x` with `t'`
and `r'`. With a positive input total in another input class, rule V2 for `x` can fail when that
input total grows. -/
theorem ruleV2At_form2_iff_of_balance {closures : PoolClosures} {n n' : SpendCounts}
    {t t' : InputTotals} {po : Payouts} {dest : ChangeDestination} {fee r r' : Nat} {x : Pool}
    (hx : closures x = .firstStage) (hdest : changePool dest = some x) (hsource : 0 < t (.notes x))
    (hsource' : 0 < t' (.notes x)) (honly : sumClassesExcept t (.notes x) = 0)
    (honly' : sumClassesExcept t' (.notes x) = 0)
    (hbalance : sumClasses t = po.total + fee + r)
    (hbalance' : sumClasses t' = po.total + fee + r') :
    RuleV2At closures n t po dest r x ↔ RuleV2At closures n' t' po dest r' x := by
  rw [ruleV2At_form2_iff hx hdest hsource honly hbalance,
    ruleV2At_form2_iff hx hdest hsource' honly' hbalance']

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

/-- Rule V2 with more value, in a lower-bound mode. Let the spend counts and the input
totals of `c` agree, and let `m` be a lower-bound mode for `c`. Let `c.TotalsLe c'` hold,
and let the spend counts and the input totals of `c'` agree. If rules V0 and V2 hold for
`c` in `m`, then rule V2 holds for `c'` in `m`. The context need not satisfy
`ctx.Guarantees`, the source value pools of `c` need not be usable, and the theorem has no
hypothesis on rule V3. -/
theorem ruleV2Holds_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hv0 : RuleV0 ctx c m) (hv2 : ctx.RuleV2Holds c m) :
    ctx.RuleV2Holds c' m := by
  have hc := hle.counts_eq
  have hbal := ruleV0_balance hv0
  have hbal' := ruleV0_balance (ruleV0_of_totals_le hc hle.totals_le hv0)
  rw [← hc] at hbal'
  intro y
  have hy : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) y := hv2 y
  show RuleV2At ctx.closures c'.counts c'.totals ctx.payouts m.destination
    (ctx.surplus c' m) y
  by_cases hstate : ctx.closures y = .firstStage
  · by_cases hd : changePool m.destination = some y
    · have honly := hlb.sumClassesExcept_totals_eq_zero hagree hd hstate
      have hlb' := (lowerBoundMode_iff_of_counts_eq hc ctx m).mp hlb
      have honly' := hlb'.sumClassesExcept_totals_eq_zero hagree' hd hstate
      by_cases hpos : 0 < c.totals (.notes y)
      · have hpos' : 0 < c'.totals (.notes y) := Nat.lt_of_lt_of_le hpos (hle.totals_le (.notes y))
        exact (ruleV2At_form2_iff_of_balance hstate hd hpos hpos' honly honly' hbal hbal').mp hy
      · have hcy : c.counts (.notes y) = 0 := (hagree (.notes y)).mpr (by omega)
        have hall : ∀ k, c.counts k = 0 := by
          intro k
          obtain ⟨z, rfl⟩ := InputClass.exists_eq_notes k
          by_cases hz : z = y
          · rw [hz]
            exact hcy
          · exact (lowerBoundMode_iff ctx c m).mp hlb y hd hstate z hz
        have htot : c'.totals = c.totals := by
          funext z
          have hzero : c.totals z = 0 := (hagree z).mp (hall z)
          have hzero' : c'.totals z = 0 := by
            apply (hagree' z).mp
            rw [← hc]
            exact hall z
          rw [hzero, hzero']
        have hsurplus : ctx.surplus c' m = ctx.surplus c m := by
          unfold RuleContext.surplus
          rw [htot, ← hc]
        rw [hsurplus, htot, ← hc]
        exact hy
    · exact ruleV2At_form1_of_totals_le hstate hd (hle.totals_le (.notes y)) hy
  · refine ruleV2At_of_ne_firstStage hstate (fun hn => ?_) hy
    rw [← hc]
    exact hn

/-! ## A sufficient candidate stays sufficient with more value -/

/-- A sufficient candidate stays sufficient with more value, in a lower-bound mode.

Hypotheses: the spend counts and the input totals of `c` agree, and `m` is a lower-bound
mode for `c`. The candidate `c'` satisfies `c.TotalsLe c'`: it has the spend counts of `c`,
and each of its input totals is at least the input total of `c` in the same value pool. The
spend counts and the input totals of `c'` agree, and the sum of the input totals of `c'`
is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`.

The context need not satisfy `ctx.Guarantees`, and the source value pools of `c` need not
be usable. The theorem has no hypothesis on rule V3. Rule V3 holds for `c`, because `c`
is admissible, and rule V3 depends only on the spend counts. -/
theorem sufficient_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  { admissible :=
      { v3 := (ruleV3_iff_of_counts_eq hle.counts_eq ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_totals_le hle.counts_eq hle.totals_le ha.v0
        v2 := ruleV2Holds_of_totals_le hagree hlb hle hagree' ha.v0 ha.v2
        v1 := ruleV1Admits_of_totals_le hle h.changeThreshold_le }
    changeThreshold_le := changeThreshold_le_surplus_of_totals_le hle h.changeThreshold_le }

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
    {m : ChangeMode} (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m)
    (hle : c.TotalsLe c') (hagree' : c'.CountsAgree) (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (h : Sufficient ctx c m) (limits : Limits) (lctx : LayoutContext) :
    Sufficient ctx c' m ∧
      (limits.WithinLimits lctx (lctx.layout ctx m c'.counts) ↔
        limits.WithinLimits lctx (lctx.layout ctx m c.counts)) :=
  ⟨sufficient_of_totals_le hagree hlb hle hagree' hmax' h,
    Limits.withinLimits_layout_iff_of_counts_eq hle.counts_eq limits lctx ctx m⟩

/-! ## A sufficient candidate stays sufficient with one more note -/

/-- Rule V2 with one more note. Let `ctx` have the mode fee under `rule`, and let the spend counts
and the input totals of `c` agree. Let `c.AddsNote c' (.notes x) v` hold: `c'` is `c` with one more
note worth `v` in the value pool `x`. Let `x` be a source value pool of `c`
(`0 < c.counts (.notes x)`), and let `rule.floor ≤ v`. Let `x` be the value pool of the change
whenever the change goes to a value pool in the first stage of closure. If rules V0 and V2 hold for
`c` in `m`, then rule V2 holds for `c'` in `m`. The context need not satisfy `ctx.Guarantees`, and
the theorem has no hypothesis on rule V3. -/
theorem ruleV2Holds_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hadd : c.AddsNote c' (.notes x) v) (hpos : 0 < c.counts (.notes x))
    (hv : rule.floor ≤ v)
    (hnote : ∀ y, changePool m.destination = some y → ctx.closures y = .firstStage → x = y)
    (hv0 : RuleV0 ctx c m) (hv2 : ctx.RuleV2Holds c m) : ctx.RuleV2Holds c' m := by
  have hbal := ruleV0_balance hv0
  have hbal' := ruleV0_balance (ruleV0_of_addNote hfee hadd hpos hv hv0)
  have hF : ctx.modeFee m c.counts ≤ ctx.modeFee m c'.counts := by
    rw [hadd.counts_eq]
    exact hfee.modeFee_le_addOne m c.counts (.notes x)
  intro y
  have hy : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) y := hv2 y
  show RuleV2At ctx.closures c'.counts c'.totals ctx.payouts m.destination
    (ctx.surplus c' m) y
  by_cases hstate : ctx.closures y = .firstStage
  · by_cases hd : changePool m.destination = some y
    · have hxy := hnote y hd hstate
      have hsource : 0 < c.totals (.notes y) := by
        rw [← hxy]
        exact (hagree.totals_pos_iff (.notes x)).mpr hpos
      have hsource' : 0 < c'.totals (.notes y) := Nat.lt_of_lt_of_le hsource
          (hadd.totals_le (.notes y))
      have hrest : ∀ j, j ≠ .notes y → c'.totals j = c.totals j := by
        intro j hj
        apply hadd.total_of_ne j
        rw [hxy]
        exact hj
      have hlt := (ruleV2At_forms2and3_iff hstate hd hsource hbal).mp hy
      have hmono : ctx.payouts.outflowExcept (ctx.modeFee m c.counts) y ≤
          ctx.payouts.outflowExcept (ctx.modeFee m c'.counts) y := by
        unfold Payouts.outflowExcept
        omega
      rw [ruleV2At_forms2and3_iff hstate hd hsource' hbal', sumClassesExcept_congr hrest]
      omega
    · exact ruleV2At_form1_of_totals_le hstate hd (hadd.totals_le (.notes y)) hy
  · refine ruleV2At_of_ne_firstStage hstate (fun hn => ?_) hy
    have hyx : y ≠ x := by
      intro hyx
      rw [hyx] at hn
      omega
    rw [hadd.counts_eq, SpendCounts.addOne_of_ne (InputClass.notes_ne_notes hyx)]
    exact hn

/-- A sufficient candidate stays sufficient with one more note in the value pool of the
change, in every change mode.

Hypotheses: `ctx` has the mode fee under `rule`, and the spend counts and the input totals
of `c` agree. `c.AddsNote c' (.notes x) v` holds: `c'` is `c` with one more note worth `v` in the
value pool `x`, which is a source value pool of `c` (`0 < c.counts (.notes x)`). The note is worth
at least the floor: `rule.floor ≤ v`. The sum of the input totals of `c'` is at most
`MAX_MONEY`. The value pool `x` is the value pool of the change whenever the change goes
to a value pool in the first stage of closure.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`. -/
theorem sufficient_of_addNote_of_changePool {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hagree : c.CountsAgree) (hadd : c.AddsNote c' (.notes x) v)
    (hpos : 0 < c.counts (.notes x)) (hv : rule.floor ≤ v)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (hnote : ∀ y, changePool m.destination = some y → ctx.closures y = .firstStage → x = y)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  have hthreshold := Nat.le_trans h.changeThreshold_le (surplus_le_of_addNote hfee hadd hpos hv m)
  { admissible :=
      { v3 := (ruleV3_iff_of_sources_eq (hadd.sources_eq hpos).symm ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_addNote hfee hadd hpos hv ha.v0
        v2 := ruleV2Holds_of_addNote hfee hagree hadd hpos hv hnote ha.v0 ha.v2
        v1 := (ChangeMode.ruleV1Admits_iff_changeThreshold _ _ _).mpr (Or.inl hthreshold) }
    changeThreshold_le := hthreshold }

/-- A sufficient candidate stays sufficient with one more note, in a lower-bound mode.

Hypotheses: `ctx` has the mode fee under `rule`, the spend counts and the input totals of
`c` agree, and `m` is a lower-bound mode for `c`. `c.AddsNote c' (.notes x) v` holds: `c'` is `c`
with one more note worth `v` in the value pool `x`, which is a source value pool of `c`
(`0 < c.counts (.notes x)`). The note is worth at least the floor: `rule.floor ≤ v`. The sum of the
input totals of `c'` is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`. The change mode
`m` is a lower-bound mode for `c'` too (`lowerBoundMode_iff_of_counts_eq_addOne`).

Under the fee rule, two facts about the mode fee hold. First, the mode fee of `c'` is at
least the mode fee of `c` (`RuleContext.HasModeFee.modeFee_le_addOne`). Form 2 holds for
`c'` by the first fact. Second, the mode fee of `c'` is at most the mode fee of `c` plus
the floor (`LayoutContext.modeFeeUnder_addOne_le_of_pos`). With `rule.floor ≤ v`, the
surplus of `c'` is then at least the surplus of `c` (`surplus_le_of_addNote`): the surplus
does not fall. When the note is worth more than the floor, the surplus of `c'` is greater
than the surplus of `c` (`surplus_lt_of_addNote`). Rule V0, rule V1 and the change
threshold hold for `c'` by the second fact. -/
theorem sufficient_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hadd : c.AddsNote c' (.notes x) v)
    (hpos : 0 < c.counts (.notes x)) (hv : rule.floor ≤ v)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  sufficient_of_addNote_of_changePool hfee hagree hadd hpos hv hmax'
    (hlb.eq_of_counts_pos hpos) h

/-! ## Admissible candidates with more value -/

/-- An admissible candidate stays admissible with more value when every admissible
candidate in the change mode is sufficient.

Hypotheses: those of `sufficient_of_totals_le`, with `c` admissible in `m` in place of
sufficient. In addition, the change threshold of `m` is 0, or `m` has two or more change
outputs. One change output under `allowDustChange` or `addDustToFee` has the change
threshold 0.

Conclusion: `c'` is admissible in `m`.

Under `reject` with a positive policy dust threshold, one change output, and the surplus
0, an admissible candidate is not sufficient. With more value, its surplus can be positive
and less than the policy dust threshold. -/
theorem admissible_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (hthreshold : m.changeThreshold ctx.settings.dustPolicy = 0 ∨ ¬ m.IsOneOutput)
    (h : Admissible ctx c m) : Admissible ctx c' m := by
  have hs : Sufficient ctx c m := by
    refine ⟨h, ?_⟩
    cases hthreshold with
    | inl hzero =>
      rw [hzero]
      exact Nat.zero_le _
    | inr hnotOne =>
      cases (ChangeMode.ruleV1Admits_iff_changeThreshold _ _ _).mp h.v1 with
      | inl hle' => exact hle'
      | inr hsurplus =>
        obtain ⟨_, hone⟩ := hsurplus
        exact absurd hone hnotOne
  exact (sufficient_of_totals_le hagree hlb hle hagree' hmax' hs).admissible

end InputSelection
