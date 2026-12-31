import InputSelection.LowerBound

/-!
# A sufficient candidate with one more note, and an admissible candidate with more value

This module holds two theorems beside those of the module `InputSelection.LowerBound`:

* a sufficient candidate stays sufficient with one more note in a source value pool, under a fee
  rule (`sufficient_of_addNote`);
* an admissible candidate stays admissible with more value in a change mode with a change output,
  when every admissible candidate in the change mode is sufficient (`admissible_of_totals_le`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## A sufficient candidate stays sufficient with one more note -/

/-- Rule V2 with one more note. Let `ctx` have the mode fee under `rule`, and let the spend counts
and the input totals of `c` agree. Let `c.AddsInput c' (.notes x) v` hold: `c'` is `c` with one more
note worth `v` in the value pool `x`. Let `x` be a source value pool of `c`
(`0 < c.counts (.notes x)`). If rule V2 holds for `c` in `m`, then rule V2 holds for `c'` in `m`,
whatever the value `v` is. When the change goes to a value pool in the first stage of closure, that
value pool is `x`: rule V2 for `c` excludes an input from outside it. The context need not satisfy
`ctx.Guarantees`, and the theorem has no hypothesis on rules V3 and V0. When rule V0 fails for a
candidate, rule V2 in this statement is at the surplus 0. -/
theorem ruleV2Holds_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hadd : c.AddsInput c' (.notes x) v) (hpos : 0 < c.counts (.notes x))
    (hv2 : ctx.RuleV2Holds c m) : ctx.RuleV2Holds c' m := by
  have hF : ctx.modeFee m c.counts ≤ ctx.modeFee m c'.counts := by
    rw [hadd.counts_eq]
    exact hfee.modeFee_le_addOne m c.counts (.notes x)
  have houtside : ∀ y, sumClassesExcept c.counts (.notes y) = 0 →
      sumClassesExcept c'.counts (.notes y) = 0 := by
    intro y h
    refine sumClassesExcept_eq_zero fun j hj => ?_
    have hzero := (sumClassesExcept_eq_zero_iff ..).mp h j hj
    rw [hadd.counts_eq, SpendCounts.addOne_of_ne fun hjx => ?_]
    · exact hzero
    · rw [hjx] at hzero
      omega
  intro y
  have hy : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) y := hv2 y
  show RuleV2At ctx.closures c'.counts c'.totals ctx.payouts m.destination
    (ctx.surplus c' m) y
  by_cases hstate : ctx.closures y = .firstStage
  · by_cases hd : changePool m.destination = some y
    · have hxy : x = y := Decidable.byContradiction fun hne => by
        have hzero := (sumClassesExcept_eq_zero_iff ..).mp
          (sumClassesExcept_counts_eq_zero_of_ruleV2At hstate hd hy) (.notes x)
          (InputClass.notes_ne_notes hne)
        omega
      have hsource : 0 < c.totals (.notes y) := by
        rw [← hxy]
        exact (hagree.totals_pos_iff (.notes x)).mpr hpos
      have hagree' := hadd.countsAgree_of_counts_pos hagree hpos
      exact ruleV2At_form2_of_totals_le hstate hd hsource (fun k => (hagree k).mp)
        (fun k => (hagree' k).mp) (houtside y) (hadd.totals_le (.notes y)) hF hy
    · exact ruleV2At_form1_of_totals_le hstate hd (houtside y) (hadd.totals_le (.notes y)) hy
  · refine ruleV2At_of_ne_firstStage hstate (fun hn => ?_) hy
    have hyx : y ≠ x := by
      intro hyx
      rw [hyx] at hn
      omega
    rw [hadd.counts_eq, SpendCounts.addOne_of_ne (InputClass.notes_ne_notes hyx)]
    exact hn

/-- A sufficient candidate stays sufficient with one more note.

Hypotheses: `ctx` has the mode fee under `rule`, and the spend counts and the input totals of `c`
agree. `c.AddsInput c' (.notes x) v` holds: `c'` is `c` with one more note worth `v` in the value
pool `x`, which is a source value pool of `c` (`0 < c.counts (.notes x)`). The note is worth at
least the floor: `rule.floor ≤ v`. The sum of the input totals of `c'` is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`.

Under the fee rule, two facts about the mode fee hold. First, the mode fee of `c'` is at least the
mode fee of `c` (`RuleContext.HasModeFee.modeFee_le_addOne`). When the change goes to a value pool
in the first stage of closure, that value pool is `x`, and neither `c` nor `c'` has an input from
outside `x`. The value that leaves the transaction apart from the payments in `x` is not less for
`c'` than for `c` by the first fact, so rule V2 holds for `c'` in `x`
(`ruleV2At_form2_of_totals_le`). Second, the mode fee of `c'` is at most the mode fee of `c` plus
the floor (`LayoutContext.modeFeeUnder_addOne_le_of_pos`). With `rule.floor ≤ v`, the surplus of
`c'` is then at least the surplus of `c` (`surplus_le_of_addInput`): the surplus does not fall. When
the note is worth more than the floor, the surplus of `c'` is greater than the surplus of `c`
(`surplus_lt_of_addInput`). Rule V0, rule V1 and the change threshold hold for `c'` by the second
fact. -/
theorem sufficient_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hadd : c.AddsInput c' (.notes x) v)
    (hpos : 0 < c.counts (.notes x)) (hv : rule.floor ≤ v)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  have hthreshold := h.meetsThreshold.mono (surplus_le_of_addInput hfee hadd (fun _ => hpos) hv m)
  { admissible :=
      { v3 := (ruleV3_iff_of_sourceSummary_eq
          (Candidate.sourceSummary_eq_of_counts_eq_addOne hpos hadd.counts_eq).symm ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_addInput hfee hadd (fun _ => hpos) hv ha.v0
        v2 := ruleV2Holds_of_addNote hfee hagree hadd hpos ha.v2
        v1 := hthreshold.ruleV1Admits _ _ }
    meetsThreshold := hthreshold }

/-! ## Admissible candidates with more value -/

/-- An admissible candidate stays admissible with more value when every admissible
candidate in the change mode is sufficient.

Hypotheses: those of `sufficient_of_totals_le`, with `c` admissible in `m` in place of sufficient,
and `m` has a change output. Without a change output, a greater surplus can exceed the cap. In
addition, one of three facts holds: the change threshold of `m` is 0, or `m` does not have one
shielded change output, or the caller gave no change memo. One shielded change output with a change
memo has the change threshold 0 under `allowDustChange` and under `addDustToFee`.

Conclusion: `c'` is admissible in `m`.

Under `reject` with a positive policy dust threshold, one shielded change output, a change memo, and
the surplus 0, an admissible candidate is not sufficient. With more value, its surplus can be
positive and less than the policy dust threshold. -/
theorem admissible_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hchange : m.HasChangeOutput) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (hthreshold : m.changeThreshold ctx.settings = some 0 ∨ ¬ m.IsOneShieldedOutput ∨
      ctx.settings.hasMemo = false)
    (h : Admissible ctx c m) : Admissible ctx c' m := by
  have hs : Sufficient ctx c m := by
    rcases hthreshold with hzero | hnotOne | hmemo
    · exact ⟨h, (ChangeMode.meetsThreshold_iff ..).mpr ⟨0, hzero, Nat.zero_le _⟩⟩
    all_goals
      rcases (ChangeMode.ruleV1Admits_iff_changeThreshold hchange _ _ _ _).mp h.v1 with
        hle' | ⟨_, hone, htrue⟩
      · exact ⟨h, hle'⟩
    · exact absurd hone hnotOne
    · exact absurd htrue (Bool.eq_false_iff.mp hmemo)
  exact (sufficient_of_totals_le hagree hle hagree' hmax' hs).admissible

end InputSelection
