import InputSelection.LowerBound
import InputSelection.AdmissibleFacts

/-!
# Candidates without a change output

This module holds the facts about a candidate in a change mode without a change output, in terms of
the context of the rules:

* rule V1 at the surplus: the wallet admits the surplus 0 under every dust action
  (`ruleV1Holds_noChangeOutput_of_surplus_eq_zero`), and no other surplus without an auxiliary fee
  (`ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none`); with a successor and an auxiliary
  fee, the wallet admits a positive surplus exactly under a condition on the value of the inputs
  (`ruleV1Holds_noChangeOutput_some_iff`);
* rule V1 of any change mode depends on the auxiliary fee only for a positive surplus that is at
  most the cap (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`);
* no candidate is sufficient in a change mode without a change output, and such a change mode is no
  lower-bound mode (`not_sufficient_of_not_hasChangeOutput`,
  `not_lowerBoundMode_of_not_hasChangeOutput`);
* when the wallet does not admit a positive surplus that is at most the cap under `addDustToFee`,
  rule V1 holds in the change mode of the successor, and its change output holds more than 0
  (`ruleV1Holds_successor_of_not_ruleV1Holds`);
* when the caller gave no change memo or the successor is a transparent change output, the
  conditions on the value of the inputs under which the wallet admits the surplus in the change mode
  of the successor (`ruleV0_and_ruleV1Holds_toMode_iff`), and those under which it admits a positive
  surplus neither without a change output nor there
  (`not_ruleV1Holds_noChangeOutput_and_successor_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V1 -/

/-- The auxiliary fee matters only for a positive surplus that is at most the cap. Let the surplus
be 0 or greater than `settings.maxSurplusToFee`. Then rule V1 of `m` holds for the auxiliary fee
`aux?` exactly when it holds for `aux?'`. So the wallet needs no auxiliary fee in these cases. -/
theorem ChangeMode.ruleV1Admits_iff_of_auxiliaryFee {settings : ChangeSettings} {surplus : Nat}
    (h : surplus = 0 ∨ settings.maxSurplusToFee < surplus) (m : ChangeMode)
    (aux? aux?' : Option Zatoshis) (fee : Nat) :
    m.RuleV1Admits settings aux? fee surplus ↔ m.RuleV1Admits settings aux?' fee surplus := by
  by_cases hchange : m.HasChangeOutput
  · rw [ruleV1Admits_iff_changeThreshold hchange, ruleV1Admits_iff_changeThreshold hchange]
  · obtain ⟨successor?, hm⟩ := exists_eq_of_not_hasChangeOutput hchange
    subst hm
    have hzero : ∀ a : Option Zatoshis,
        (noChangeOutput successor?).RuleV1Admits settings a fee surplus ↔ surplus = 0 := by
      intro a
      refine ⟨fun hadm => hadm.elim id fun hfee => ?_, Or.inl⟩
      obtain ⟨_, _, _, _, hle, _⟩ := (surplusToFee_iff ..).mp hfee
      rcases h with hz | hlt
      · exact hz
      · exact absurd hle (Nat.not_le_of_lt hlt)
    rw [hzero, hzero]

variable {ctx : RuleContext} {c : Candidate} {successor? : Option Successor}

/-- Rule V1 for a candidate without a change output: the surplus is 0, or the wallet adds it to the
fee (`SurplusToFee`), for the auxiliary fee and the mode fee of the candidate. -/
theorem ruleV1Holds_noChangeOutput_iff (ctx : RuleContext) (c : Candidate)
    (successor? : Option Successor) :
    ctx.RuleV1Holds c (.noChangeOutput successor?) ↔
      (ctx.surplus c (.noChangeOutput successor?) = 0 ∨
        SurplusToFee ctx.settings successor?
          (ctx.auxiliaryFee? (.noChangeOutput successor?) c.counts)
          (ctx.modeFee (.noChangeOutput successor?) c.counts)
          (ctx.surplus c (.noChangeOutput successor?))) :=
  Iff.rfl

/-- Without a change output, rule V1 holds at the surplus 0, under every dust action. -/
theorem ruleV1Holds_noChangeOutput_of_surplus_eq_zero
    (h : ctx.surplus c (.noChangeOutput successor?) = 0) :
    ctx.RuleV1Holds c (.noChangeOutput successor?) :=
  (ruleV1Holds_noChangeOutput_iff ..).mpr (Or.inl h)

/-- Without a change output and without an auxiliary fee, rule V1 holds exactly at the surplus 0.
The auxiliary fee is `none` without a successor, and when the mode fee of the successor exceeds
`MAX_MONEY`. -/
theorem ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none
    (haux : ctx.auxiliaryFee? (.noChangeOutput successor?) c.counts = none) :
    ctx.RuleV1Holds c (.noChangeOutput successor?) ↔
      ctx.surplus c (.noChangeOutput successor?) = 0 := by
  refine ⟨fun h => h.elim id fun hfee => ?_, ruleV1Holds_noChangeOutput_of_surplus_eq_zero⟩
  obtain ⟨_, _, _, hsome, _⟩ := (surplusToFee_iff ..).mp hfee
  rw [haux] at hsome
  nomatch hsome

/-- Without a change output and with a successor, rule V1 by the value of the inputs. Let the
successor be `s`, let its mode fee be at most `MAX_MONEY`, and let rule V0 hold without a change
output. Write `P'` for the payouts with the ZIP 233 amount, plus the mode fee of the successor. Then
rule V1 holds exactly when the surplus is 0, or the surplus is at most `maxSurplusToFee` and one of
two cases holds: the sum of the input totals is `P'`, or the dust action is `addDustToFee` and the
sum of the input totals is less than `P'` plus the dust cutoff of `s`. -/
theorem ruleV1Holds_noChangeOutput_some_iff {s : Successor}
    (haux : ctx.modeFee s.toMode c.counts ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.noChangeOutput (some s))) :
    ctx.RuleV1Holds c (.noChangeOutput (some s)) ↔
      (ctx.surplus c (.noChangeOutput (some s)) = 0 ∨
        (ctx.surplus c (.noChangeOutput (some s)) ≤ ctx.settings.maxSurplusToFee ∧
          (sumClasses c.totals = ctx.payouts.total + ctx.modeFee s.toMode c.counts ∨
            (ctx.settings.dustPolicy.action = .addDustToFee ∧
              sumClasses c.totals < ctx.payouts.total + ctx.modeFee s.toMode c.counts +
                ctx.settings.dustPolicy.dustCutoff s)))) := by
  have hbal := ruleV0_balance hv0
  have hfee : ctx.auxiliaryFee? (.noChangeOutput (some s)) c.counts =
      some ⟨ctx.modeFee s.toMode c.counts, haux⟩ := Zatoshis.ofNat?_of_le haux
  rw [ruleV1Holds_noChangeOutput_iff, hfee]
  refine or_congr_right (and_congr_right fun _ => or_congr ?_ (and_congr_right fun _ => ?_)) <;>
    dsimp only <;> omega

/-! ## Sufficient candidates and lower-bound modes -/

/-- No candidate is sufficient in a change mode without a change output, also not an admissible
one. -/
theorem not_sufficient_of_not_hasChangeOutput {m : ChangeMode} (h : ¬ m.HasChangeOutput)
    (ctx : RuleContext) (c : Candidate) : ¬ Sufficient ctx c m :=
  fun hsuff => h hsuff.hasChangeOutput

/-- A change mode without a change output is a lower-bound mode for no candidate, also not for one
with one source value pool. -/
theorem not_lowerBoundMode_of_not_hasChangeOutput {m : ChangeMode} (h : ¬ m.HasChangeOutput)
    (ctx : RuleContext) (c : Candidate) : ¬ LowerBoundMode ctx c m :=
  fun hlb => h hlb.1

/-! ## A candidate between a change mode without a change output and its successor -/

/-- When the wallet does not admit a surplus that is at most the cap under `addDustToFee`, rule V1
holds in the change mode of the successor.

Hypotheses: the dust action is `addDustToFee`; rule V0 holds without a change output; the surplus
without a change output is at most `maxSurplusToFee`; the mode fee of the successor `s` is at most
`MAX_MONEY`; and rule V1 does not hold without a change output.

Conclusion: in the change mode of `s`, rules V0 and V1 hold, and the surplus is positive and at
least the dust cutoff of `s`. The candidate can still fail the limit test or rule V2 in that change
mode. -/
theorem ruleV1Holds_successor_of_not_ruleV1Holds {s : Successor}
    (haction : ctx.settings.dustPolicy.action = .addDustToFee)
    (hv0 : RuleV0 ctx c (.noChangeOutput (some s)))
    (hle : ctx.surplus c (.noChangeOutput (some s)) ≤ ctx.settings.maxSurplusToFee)
    (haux : ctx.modeFee s.toMode c.counts ≤ MAX_MONEY)
    (h : ¬ ctx.RuleV1Holds c (.noChangeOutput (some s))) :
    RuleV0 ctx c s.toMode ∧ 0 < ctx.surplus c s.toMode ∧
      ctx.settings.dustPolicy.dustCutoff s ≤ ctx.surplus c s.toMode ∧
      ctx.RuleV1Holds c s.toMode := by
  rw [ruleV1Holds_noChangeOutput_some_iff haux hv0] at h
  simp only [haction, true_and] at h
  have hv0' : RuleV0 ctx c s.toMode := by
    rw [ruleV0_iff]
    omega
  have hvalue : 0 < ctx.surplus c s.toMode ∧
      ctx.settings.dustPolicy.dustCutoff s ≤ ctx.surplus c s.toMode := by
    unfold RuleContext.surplus
    omega
  exact ⟨hv0', hvalue.1, hvalue.2,
    s.ruleV1Admits_of_dustCutoff_le hvalue.2 (Or.inl hvalue.1) _ _⟩

/-- Rules V0 and V1 in the change mode of a successor, by the value of the inputs.

Hypotheses: when the successor `s` is one shielded change output, the caller gave no change memo;
and `threshold` is the change threshold of the change mode of `s`.

Conclusion: rules V0 and V1 both hold in that change mode exactly when the sum of the input totals
is at least the payouts with the ZIP 233 amount, plus the mode fee of `s`, plus `threshold`. -/
theorem ruleV0_and_ruleV1Holds_toMode_iff {s : Successor} {threshold : Nat}
    (hmemo : s.toMode.IsOneShieldedOutput → ctx.settings.hasMemo = false)
    (ht : s.toMode.changeThreshold ctx.settings = some threshold) :
    (RuleV0 ctx c s.toMode ∧ ctx.RuleV1Holds c s.toMode) ↔
      ctx.payouts.total + ctx.modeFee s.toMode c.counts + threshold ≤ sumClasses c.totals := by
  have hv1 : ctx.RuleV1Holds c s.toMode ↔ threshold ≤ ctx.surplus c s.toMode := by
    refine (ChangeMode.ruleV1Admits_iff_changeThreshold s.hasChangeOutput_toMode _ _ _ _).trans ?_
    rw [ChangeMode.meetsThreshold_iff, ht]
    refine ⟨fun h => h.elim (fun ⟨_, h1, h2⟩ => (Option.some.inj h1).symm ▸ h2) fun h => ?_,
      fun h => Or.inl ⟨threshold, rfl, h⟩⟩
    exact absurd h.2.2 (Bool.eq_false_iff.mp (hmemo h.2.1))
  rw [hv1, ruleV0_iff]
  unfold RuleContext.surplus
  omega

/-- The cases in which the wallet admits a positive surplus neither without a change output nor in
the change mode of the successor.

Hypotheses: when the successor `s` is one shielded change output, the caller gave no change memo;
`threshold` is the change threshold of the change mode of `s`; rule V0 holds without a change
output; the surplus without a change output is positive; and the mode fee of `s` is at most
`MAX_MONEY`.

Conclusion: write `I` for the sum of the input totals, and `P'` for the payouts with the ZIP 233
amount, plus the mode fee of `s`. Rule V1 does not hold without a change output, and rules V0 and V1
do not both hold in the change mode of `s`, exactly when `I` is less than `P' + threshold` and one
of two cases holds:

* the surplus without a change output is greater than `maxSurplusToFee`;
* `I` is not `P'`, and under `addDustToFee` `I` is at least `P'` plus the dust cutoff of `s`. -/
theorem not_ruleV1Holds_noChangeOutput_and_successor_iff {s : Successor} {threshold : Nat}
    (hmemo : s.toMode.IsOneShieldedOutput → ctx.settings.hasMemo = false)
    (ht : s.toMode.changeThreshold ctx.settings = some threshold)
    (hv0 : RuleV0 ctx c (.noChangeOutput (some s)))
    (hpos : 0 < ctx.surplus c (.noChangeOutput (some s)))
    (haux : ctx.modeFee s.toMode c.counts ≤ MAX_MONEY) :
    (¬ ctx.RuleV1Holds c (.noChangeOutput (some s)) ∧
        ¬ (RuleV0 ctx c s.toMode ∧ ctx.RuleV1Holds c s.toMode)) ↔
      (sumClasses c.totals < ctx.payouts.total + ctx.modeFee s.toMode c.counts + threshold ∧
        (ctx.settings.maxSurplusToFee < ctx.surplus c (.noChangeOutput (some s)) ∨
          (sumClasses c.totals ≠ ctx.payouts.total + ctx.modeFee s.toMode c.counts ∧
            (ctx.settings.dustPolicy.action = .addDustToFee →
              ctx.payouts.total + ctx.modeFee s.toMode c.counts +
                ctx.settings.dustPolicy.dustCutoff s ≤ sumClasses c.totals)))) := by
  rw [ruleV1Holds_noChangeOutput_some_iff haux hv0, ruleV0_and_ruleV1Holds_toMode_iff hmemo ht]
  by_cases hadd : ctx.settings.dustPolicy.action = .addDustToFee
  · simp only [hadd, true_and, true_implies]
    omega
  · simp only [hadd, false_and, false_implies, or_false, and_true]
    omega

end InputSelection
