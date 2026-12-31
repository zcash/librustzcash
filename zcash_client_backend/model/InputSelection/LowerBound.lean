import InputSelection.ModeFeeContext
import InputSelection.Cap

/-!
# Lower-bound modes, and candidates with more value

A change mode with a change output is a lower-bound mode on a set of source value pools unless two
conditions hold: the change goes to a value pool in the first stage of closure, and some other value
pool is in the set (`LowerBoundModeOn`). A change mode is a lower-bound mode for a candidate when it
is a lower-bound mode on the source value pools of the candidate (`LowerBoundMode`, with its form in
terms of the spend counts `lowerBoundMode_iff`). In a lower-bound mode, rule V2 has two cases for a
value pool in the first stage of closure. For such a value pool that does not receive the change,
the condition of rule V2 is a lower bound on the input total of that value pool. For such a value
pool to which the change goes, with its notes as the only source class, the condition does not
depend on the input totals, when rule V0 holds and the spend counts and the input totals agree.

The module holds these theorems:

* the rules for a candidate `c'` with more value than a candidate `c`: rule V3 holds for `c'`
  exactly when rule V3 holds for `c`; rule V1 holds for `c'` when the surplus of `c` is at least the
  change threshold; and rule V2 holds for `c'` when the change mode is a lower-bound mode for `c`
  and rules V0 and V2 hold for `c`;
* a sufficient candidate stays sufficient with more value, in a lower-bound mode
  (`sufficient_of_totals_le`);
* in a lower-bound mode, a sufficient candidate stays sufficient with more value, and candidates
  with the same spend counts are within the limits together
  (`sufficient_and_withinLimits_iff_of_totals_le`);
* a lower-bound mode stays a lower-bound mode for a candidate with spend counts that are no
  greater (`LowerBoundMode.of_counts_le`).

In this module, a candidate `c'` with more value than a candidate `c` satisfies `c.TotalsLe c'`: the
two candidates have the same spend counts, and each input total of `c'` is at least the input total
of `c` in the same input class. Four properties are also hypotheses of the theorems, of each theorem
those that it needs. The spend counts and the input totals of `c` agree. The spend counts and the
input totals of `c'` agree, so each input class with the spend count 0 has the input total 0 in
`c'`. The sum of the input totals of `c'` is at most `MAX_MONEY`. In every input class without a
value pool, the input total of `c'` is the input total of `c`: with more value in a transparent
input class, rule V2 can fail in a value pool in the first stage of closure to which the change
goes.

The model represents a candidate by its spend counts and its input totals, without notes.
The facts about the most valuable notes that these theorems take as hypotheses are proved
in the module `InputSelection.MostValuable`, in `MostValuableArrangement.dominance`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Lower-bound modes -/

/-- A lower-bound mode on a set of source value pools. The argument `closures` is the closure
states, `U` is the set of source value pools, and `m` is the change mode. A change mode with a
change output is a lower-bound mode on `U` unless the change goes to a value pool in the first stage
of closure and some other value pool is in `U`. The proposition is that `m` has a change output
(`ChangeMode.HasChangeOutput`), and that, for every value pool `x` in the first stage of closure
under `closures` that the change of `m` goes to, every value pool `y` other than `x` is not in `U`:
`U y = false`. -/
def LowerBoundModeOn (closures : PoolClosures) (U : PoolSet) (m : ChangeMode) : Prop :=
  m.HasChangeOutput ∧ ∀ x, changePool m.destination = some x → closures x = .firstStage →
    ∀ y, y ≠ x → U y = false

/-- `LowerBoundModeOn` is decidable. -/
instance (closures : PoolClosures) (U : PoolSet) (m : ChangeMode) :
    Decidable (LowerBoundModeOn closures U m) :=
  inferInstanceAs (Decidable (m.HasChangeOutput ∧ ∀ x, changePool m.destination = some x →
    closures x = .firstStage → ∀ y, y ≠ x → U y = false))

/-- A lower-bound mode. The argument `ctx` is the context, `c` is the candidate, and `m` is the
change mode. A change mode with a change output is a lower-bound mode for a candidate unless the
change goes to a value pool in the first stage of closure and some other value pool is a source
value pool of the candidate. The proposition is `LowerBoundModeOn ctx.closures c.sources m`: `m` has
a change output, and for every value pool `x` in the first stage of closure that the change of `m`
goes to, every value pool `y` other than `x` is not a source value pool of `c`. In terms of the
spend counts, `c.counts (.notes y) = 0` (`lowerBoundMode_iff`).

A change mode whose change goes to a value pool that is not in the first stage of closure is a
lower-bound mode for every candidate. Let `ctx.Guarantees` hold, and let rule V3 hold for `c` in
`m`. Then the change goes to a value pool in the first stage of closure only if the notes of that
value pool are the only source class of `c`. The definition also covers a context without the
guarantees, in which rule V3 can hold for change in a source value pool in the first stage of
closure although `c` has another source value pool. The change mode `m` is then not a lower-bound
mode for `c`. A transparent input class is not a source value pool: in such a context, a lower-bound
mode can have rule V2 in its third form beside a transparent input. For a candidate of notes
(`Candidate.NotesOnly`) whose spend counts and input totals agree, a change mode `m` with a change
output is not a lower-bound mode for `c` exactly when rule V2 has its third form for `c` in `m`. The
definition also covers change modes that rule V3 excludes. If the change goes to a value pool in the
first stage of closure that is not a source value pool, and another value pool is a source value
pool, then `m` is not a lower-bound mode. Transparent change goes to no value pool, so a change mode
with transparent change is a lower-bound mode for every candidate. A change mode without a change
output is a lower-bound mode for no candidate: the wallet admits no greater surplus than the cap, so
more value can make a candidate inadmissible. -/
def LowerBoundMode (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  LowerBoundModeOn ctx.closures c.sources m

/-- The lower-bound mode is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (LowerBoundMode ctx c m) :=
  inferInstanceAs (Decidable (LowerBoundModeOn ctx.closures c.sources m))

/-- A change mode is a lower-bound mode for a candidate exactly when it has a change output and, for
every value pool `x` in the first stage of closure that the change of `m` goes to, every value pool
`y` other than `x` has the spend count 0: `c.counts (.notes y) = 0`. -/
theorem lowerBoundMode_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    LowerBoundMode ctx c m ↔
      (m.HasChangeOutput ∧
        ∀ x, changePool m.destination = some x → ctx.closures x = .firstStage →
          ∀ y, y ≠ x → c.counts (.notes y) = 0) := by
  have hzero : ∀ y, c.sources y = false ↔ c.counts (.notes y) = 0 := by
    intro y
    rw [← Bool.not_eq_true, Candidate.sources_eq_true_iff]
    omega
  constructor
  · intro ⟨hchange, h⟩
    exact ⟨hchange, fun x hdest hx y hy => (hzero y).mp (h x hdest hx y hy)⟩
  · intro ⟨hchange, h⟩
    exact ⟨hchange, fun x hdest hx y hy => (hzero y).mpr (h x hdest hx y hy)⟩

/-- A change mode is not a lower-bound mode for a candidate exactly when it has no change output, or
the change goes to a value pool `x` in the first stage of closure, and some value pool `y` other
than `x` has a positive spend count: `0 < c.counts (.notes y)`. -/
theorem not_lowerBoundMode_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ¬ LowerBoundMode ctx c m ↔
      (¬ m.HasChangeOutput ∨
        ∃ x, changePool m.destination = some x ∧ ctx.closures x = .firstStage ∧
          ∃ y, y ≠ x ∧ 0 < c.counts (.notes y)) := by
  rw [lowerBoundMode_iff]
  constructor
  · intro h
    by_cases hchange : m.HasChangeOutput
    · refine Or.inr (Decidable.byContradiction fun hnone => h ⟨hchange, ?_⟩)
      intro x hdest hx y hy
      by_cases hpos : 0 < c.counts (.notes y)
      · exact (hnone ⟨x, hdest, hx, y, hy, hpos⟩).elim
      · omega
    · exact Or.inl hchange
  · intro h ⟨hchange, hzero⟩
    rcases h with hnot | ⟨x, hdest, hx, y, hy, hpos⟩
    · exact hnot hchange
    · have hz := hzero x hdest hx y hy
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
  obtain ⟨hchange, h⟩ := (lowerBoundMode_iff ctx c m).mp h
  refine (lowerBoundMode_iff ctx c' m).mpr ⟨hchange, fun x hdest hx y hy => ?_⟩
  have hzero := h x hdest hx y hy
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
have the input total 0 when the value pool of the change is in the first stage of closure and the
candidate is a candidate of notes. Let `m` be a lower-bound mode for `c`, let the spend counts and
the input totals of `c` agree, and let `c` be a candidate of notes (`Candidate.NotesOnly`). Let the
change of `m` go to the value pool `x` in the first stage of closure. Then
`sumClassesExcept c.totals (.notes x) = 0`. -/
theorem LowerBoundMode.sumClassesExcept_totals_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hlb : LowerBoundMode ctx c m) (hagree : c.CountsAgree)
    (hnotes : c.NotesOnly) (hdest : changePool m.destination = some x)
    (hx : ctx.closures x = .firstStage) : sumClassesExcept c.totals (.notes x) = 0 :=
  sumClassesExcept_eq_zero fun j =>
    InputClass.of_notes_of_pool?_eq_none (P := fun j => j ≠ .notes x → c.totals j = 0)
      (fun y hy => (hagree (.notes y)).mp (((lowerBoundMode_iff ctx c m).mp hlb).2 x hdest hx y
        fun hyx => hy (congrArg InputClass.notes hyx)))
      (fun _ hp _ => hnotes.totals_eq_zero hagree hp) j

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
  · have hzero := ((lowerBoundMode_iff ctx c m).mp hlb).2 y hd hy x hxy
    omega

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
let the spend counts and the input totals of `c'` agree, and let `c'` have the input totals of `c`
in every input class without a value pool. If rules V0 and V2 hold for `c` in `m`, then rule V2
holds for `c'` in `m`. The context need not satisfy `ctx.Guarantees`, the source value pools of
`c` need not be usable, and the theorem has no hypothesis on rule V3. -/
theorem ruleV2Holds_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hfixed : ∀ k, k.pool? = none → c'.totals k = c.totals k)
    (hv0 : RuleV0 ctx c m) (hv2 : ctx.RuleV2Holds c m) : ctx.RuleV2Holds c' m := by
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
    · have hrest : ∀ j, j ≠ .notes y → c'.totals j = c.totals j := by
        refine InputClass.of_notes_of_pool?_eq_none (fun z hz => ?_) (fun j hp _ => hfixed j hp)
        have hzero := ((lowerBoundMode_iff ctx c m).mp hlb).2 y hd hstate z
          fun hzy => hz (congrArg InputClass.notes hzy)
        have hzero' : c'.counts (.notes z) = 0 := by
          rw [← hc]
          exact hzero
        rw [(hagree' _).mp hzero', (hagree _).mp hzero]
      by_cases hpos : 0 < c.totals (.notes y)
      · have hpos' : 0 < c'.totals (.notes y) :=
          Nat.lt_of_lt_of_le hpos (hle.totals_le (.notes y))
        have hlt := (ruleV2At_forms2and3_iff hstate hd hpos hbal).mp hy
        rw [ruleV2At_forms2and3_iff hstate hd hpos' hbal', sumClassesExcept_congr hrest]
        exact hlt
      · have hcy : c.counts (.notes y) = 0 := (hagree (.notes y)).mpr (by omega)
        have htot : c'.totals = c.totals := by
          funext z
          by_cases hz : z = .notes y
          · rw [hz, (hagree (.notes y)).mp hcy]
            apply (hagree' (.notes y)).mp
            rw [← hc]
            exact hcy
          · exact hrest z hz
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
and each of its input totals is at least the input total of `c` in the same input class. In
every input class without a value pool, the input total of `c'` is the input total of `c`. The
spend counts and the input totals of `c'` agree, and the sum of the input totals of `c'`
is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`.

The context need not satisfy `ctx.Guarantees`, and the source value pools of `c` need not
be usable. The theorem has no hypothesis on rule V3. Rule V3 holds for `c`, because `c`
is admissible, and rule V3 depends only on the spend counts. -/
theorem sufficient_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hfixed : ∀ k, k.pool? = none → c'.totals k = c.totals k)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY) (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  { admissible :=
      { v3 := (ruleV3_iff_of_counts_eq hle.counts_eq ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_totals_le hle.counts_eq hle.totals_le ha.v0
        v2 := ruleV2Holds_of_totals_le hagree hlb hle hagree' hfixed ha.v0 ha.v2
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
    {m : ChangeMode} (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m)
    (hle : c.TotalsLe c') (hagree' : c'.CountsAgree)
    (hfixed : ∀ k, k.pool? = none → c'.totals k = c.totals k)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY) (h : Sufficient ctx c m) (limits : Limits)
    (lctx : LayoutContext) :
    Sufficient ctx c' m ∧
      (limits.WithinLimits lctx (lctx.layout ctx m c'.counts) ↔
        limits.WithinLimits lctx (lctx.layout ctx m c.counts)) :=
  ⟨sufficient_of_totals_le hagree hlb hle hagree' hfixed hmax' h,
    Limits.withinLimits_layout_iff_of_counts_eq hle.counts_eq limits lctx ctx m⟩

end InputSelection
