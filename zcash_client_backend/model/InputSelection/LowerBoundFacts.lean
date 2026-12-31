import InputSelection.LowerBound

/-!
# A sufficient candidate with one more note, and an admissible candidate with more value

This module holds two theorems about candidates in a lower-bound mode (module
`InputSelection.LowerBound`):

* a sufficient candidate stays sufficient with one more note in a source value pool, in a
  lower-bound mode and under a fee rule (`sufficient_of_addNote`);
* an admissible candidate stays admissible with more value when every admissible
  candidate in the change mode is sufficient (`admissible_of_totals_le`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## A sufficient candidate stays sufficient with one more note -/

/-- Rule V2 with one more note. Let `ctx` have the mode fee under `rule`, and let the spend counts
and the input totals of `c` agree. Let `c.AddsInput c' (.notes x) v` hold: `c'` is `c` with one more
note worth `v` in the value pool `x`. Let `x` be a source value pool of `c`
(`0 < c.counts (.notes x)`), and let `rule.floor ≤ v`. Let `x` be the value pool of the change
whenever the change goes to a value pool in the first stage of closure. If rules V0 and V2 hold for
`c` in `m`, then rule V2 holds for `c'` in `m`. The context need not satisfy `ctx.Guarantees`, and
the theorem has no hypothesis on rule V3. -/
theorem ruleV2Holds_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hadd : c.AddsInput c' (.notes x) v) (hpos : 0 < c.counts (.notes x))
    (hv : rule.floor ≤ v)
    (hnote : ∀ y, changePool m.destination = some y → ctx.closures y = .firstStage → x = y)
    (hv0 : RuleV0 ctx c m) (hv2 : ctx.RuleV2Holds c m) : ctx.RuleV2Holds c' m := by
  have hbal := ruleV0_balance hv0
  have hbal' := ruleV0_balance (ruleV0_of_addInput hfee hadd (fun _ => hpos) hv hv0)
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
    · have hxy := hnote y hd hstate
      have hsource : 0 < c.totals (.notes y) := by
        rw [← hxy]
        exact (hagree.totals_pos_iff (.notes x)).mpr hpos
      have hsource' : 0 < c'.totals (.notes y) := Nat.lt_of_lt_of_le hsource
          (hadd.totals_le (.notes y))
      have hagree' := hadd.countsAgree_of_counts_pos hagree hpos
      obtain ⟨hzero, hlt⟩ :=
        (ruleV2At_form2_iff hstate hd hsource (fun k => (hagree k).mp) hbal).mp hy
      have hmono : ctx.payouts.outflowExcept (ctx.modeFee m c.counts) y ≤
          ctx.payouts.outflowExcept (ctx.modeFee m c'.counts) y := by
        unfold Payouts.outflowExcept
        omega
      exact (ruleV2At_form2_iff hstate hd hsource' (fun k => (hagree' k).mp) hbal').mpr
        ⟨houtside y hzero, Nat.lt_of_lt_of_le hlt hmono⟩
    · exact ruleV2At_form1_of_totals_le hstate hd (houtside y) (hadd.totals_le (.notes y)) hy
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
of `c` agree. `c.AddsInput c' (.notes x) v` holds: `c'` is `c` with one more note worth `v` in the
value pool `x`, which is a source value pool of `c` (`0 < c.counts (.notes x)`). The note is worth
at least the floor: `rule.floor ≤ v`. The sum of the input totals of `c'` is at most
`MAX_MONEY`. The value pool `x` is the value pool of the change whenever the change goes
to a value pool in the first stage of closure.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`. -/
theorem sufficient_of_addNote_of_changePool {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hagree : c.CountsAgree) (hadd : c.AddsInput c' (.notes x) v)
    (hpos : 0 < c.counts (.notes x)) (hv : rule.floor ≤ v)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (hnote : ∀ y, changePool m.destination = some y → ctx.closures y = .firstStage → x = y)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  have ha := h.admissible
  have hthreshold := h.meetsThreshold.mono (surplus_le_of_addInput hfee hadd (fun _ => hpos) hv m)
  { admissible :=
      { v3 := (ruleV3_iff_of_sourceSummary_eq
          (Candidate.sourceSummary_eq_of_counts_eq_addOne hpos hadd.counts_eq).symm ctx m).mp ha.v3
        inRange := hmax'
        v0 := ruleV0_of_addInput hfee hadd (fun _ => hpos) hv ha.v0
        v2 := ruleV2Holds_of_addNote hfee hagree hadd hpos hv hnote ha.v0 ha.v2
        v1 := hthreshold.ruleV1Admits _ _ }
    meetsThreshold := hthreshold }

/-- A sufficient candidate stays sufficient with one more note, in a lower-bound mode.

Hypotheses: `ctx` has the mode fee under `rule`, the spend counts and the input totals of
`c` agree, and `m` is a lower-bound mode for `c`. `c.AddsInput c' (.notes x) v` holds: `c'` is `c`
with one more note worth `v` in the value pool `x`, which is a source value pool of `c`
(`0 < c.counts (.notes x)`). The note is worth at least the floor: `rule.floor ≤ v`. The sum of the
input totals of `c'` is at most `MAX_MONEY`.

Conclusion: if `c` is sufficient in `m`, then `c'` is sufficient in `m`. The change mode
`m` is a lower-bound mode for `c'` too (`lowerBoundMode_iff_of_counts_eq_addOne`).

Under the fee rule, two facts about the mode fee hold. First, the mode fee of `c'` is at least the
mode fee of `c` (`RuleContext.HasModeFee.modeFee_le_addOne`). Form 2 of rule V2 has the condition
`0 < po.outflowExcept fee x` (`ruleV2At_form2_iff`). When the change goes to `x` and `x` is in the
first stage of closure, neither `c` nor `c'` has an input from outside `x`, and the value on the
right side for `c'` is at least that for `c` by the first fact, so rule V2 holds for `c'` in `x`.
Second, the mode fee of `c'` is at most the mode fee of `c` plus the floor
(`LayoutContext.modeFeeUnder_addOne_le_of_pos`). With `rule.floor ≤ v`, the surplus of `c'` is then
at least the surplus of `c` (`surplus_le_of_addInput`): the surplus does not fall. When the note is
worth more than the floor, the surplus of `c'` is greater than the surplus of `c`
(`surplus_lt_of_addInput`). Rule V0, rule V1 and the change threshold hold for `c'` by the second
fact. -/
theorem sufficient_of_addNote {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c c' : Candidate} {m : ChangeMode} {x : Pool} {v : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hadd : c.AddsInput c' (.notes x) v)
    (hpos : 0 < c.counts (.notes x)) (hv : rule.floor ≤ v)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (h : Sufficient ctx c m) : Sufficient ctx c' m :=
  sufficient_of_addNote_of_changePool hfee hagree hadd hpos hv hmax'
    (hlb.eq_of_counts_pos hpos) h

/-! ## Admissible candidates with more value -/

/-- An admissible candidate stays admissible with more value when every admissible
candidate in the change mode is sufficient.

Hypotheses: those of `sufficient_of_totals_le`, with `c` admissible in `m` in place of sufficient.
In addition, one of three facts holds: the change threshold of `m` is 0, or `m` does not have one
shielded change output, or the caller gave no change memo. One shielded change output with a change
memo has the change threshold 0 under `allowDustChange` and under `addDustToFee`.

Conclusion: `c'` is admissible in `m`.

Under `reject` with a positive policy dust threshold, one shielded change output, a change memo, and
the surplus 0, an admissible candidate is not sufficient. With more value, its surplus can be
positive and less than the policy dust threshold. -/
theorem admissible_of_totals_le {ctx : RuleContext} {c c' : Candidate} {m : ChangeMode}
    (hagree : c.CountsAgree) (hlb : LowerBoundMode ctx c m) (hle : c.TotalsLe c')
    (hagree' : c'.CountsAgree) (hfixed : ∀ k, k.pool? = none → c'.totals k = c.totals k)
    (hmax' : sumClasses c'.totals ≤ MAX_MONEY)
    (hthreshold : m.changeThreshold ctx.settings = some 0 ∨ ¬ m.IsOneShieldedOutput ∨
      ctx.settings.hasMemo = false)
    (h : Admissible ctx c m) : Admissible ctx c' m := by
  have hs : Sufficient ctx c m := by
    rcases hthreshold with hzero | hnotOne | hmemo
    · exact ⟨h, (ChangeMode.meetsThreshold_iff ..).mpr ⟨0, hzero, Nat.zero_le _⟩⟩
    all_goals
      rcases (ChangeMode.ruleV1Admits_iff_changeThreshold hlb.1 _ _ _ _).mp h.v1 with
        hle' | ⟨_, hone, htrue⟩
      · exact ⟨h, hle'⟩
    · exact absurd hone hnotOne
    · exact absurd htrue (Bool.eq_false_iff.mp hmemo)
  exact (sufficient_of_totals_le hagree hlb hle hagree' hfixed hmax' hs).admissible

end InputSelection
