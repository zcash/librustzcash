import InputSelection.LowerBound
import InputSelection.AdmissibleFacts

/-!
# Candidates without a change output

This module holds the facts about a candidate in a change mode without a change output, in terms of
the context of the rules:

* rule V1 at the surplus: the wallet admits the surplus 0 under every dust action
  (`ruleV1Holds_noChangeOutput_of_surplus_eq_zero`), and no other surplus under a dust action other
  than `addDustToFee` (`ruleV1Holds_noChangeOutput_iff_of_ne_addDustToFee`) or without an auxiliary
  fee (`ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none`); under `addDustToFee`, the wallet
  admits a positive surplus exactly under a condition on the value of the inputs
  (`ruleV1Holds_noChangeOutput_some_iff`);
* rule V1 of any change mode depends on the auxiliary fee only under `addDustToFee` and for a
  positive surplus that is at most the cap (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`);
* no candidate is sufficient in a change mode without a change output, and such a change mode is no
  lower-bound mode (`not_sufficient_of_not_hasChangeOutput`,
  `not_lowerBoundMode_of_not_hasChangeOutput`);
* when the wallet does not admit a positive surplus that is at most the cap under `addDustToFee`,
  rule V1 holds in the change mode of the successor (`ruleV1Holds_successor_of_not_ruleV1Holds`), if
  its change output would hold more than 0 or the caller gave a change memo;
* the theorem `not_ruleV1Holds_noChangeOutput_and_transparent_iff` gives the cases in which the
  wallet admits a positive surplus neither without a change output nor with a transparent successor.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V1 -/

/-- The auxiliary fee matters only under `addDustToFee`, for a positive surplus that is at most the
cap. Let the dust action not be `addDustToFee`, or let the surplus be 0 or greater than
`settings.maxSurplusToFee`. Then rule V1 of `m` holds for the auxiliary fee `aux?` exactly when it
holds for `aux?'`. So the wallet needs no auxiliary fee in these cases. -/
theorem ChangeMode.ruleV1Admits_iff_of_auxiliaryFee {settings : ChangeSettings} {surplus : Nat}
    (h : settings.dustPolicy.action ≠ .addDustToFee ∨ surplus = 0 ∨
      settings.maxSurplusToFee < surplus) (m : ChangeMode) (aux? aux?' : Option Zatoshis)
    (fee : Nat) :
    m.RuleV1Admits settings aux? fee surplus ↔ m.RuleV1Admits settings aux?' fee surplus := by
  by_cases hchange : m.HasChangeOutput
  · rw [ruleV1Admits_iff_changeThreshold hchange, ruleV1Admits_iff_changeThreshold hchange]
  · obtain ⟨successor?, hm⟩ := exists_eq_of_not_hasChangeOutput hchange
    subst hm
    have hzero : ∀ a : Option Zatoshis,
        (noChangeOutput successor?).RuleV1Admits settings a fee surplus ↔ surplus = 0 := by
      intro a
      refine ⟨fun hadm => hadm.elim id fun hfee => ?_, Or.inl⟩
      obtain ⟨_, _, _, _, hadd, hle, _⟩ := (surplusToFee_iff ..).mp hfee
      rcases h with hne | hz | hlt
      · exact absurd hadd hne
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

/-- Without a change output and under a dust action other than `addDustToFee`, rule V1 holds exactly
at the surplus 0. -/
theorem ruleV1Holds_noChangeOutput_iff_of_ne_addDustToFee
    (haction : ctx.settings.dustPolicy.action ≠ .addDustToFee) (c : Candidate)
    (successor? : Option Successor) :
    ctx.RuleV1Holds c (.noChangeOutput successor?) ↔
      ctx.surplus c (.noChangeOutput successor?) = 0 := by
  refine ⟨fun h => h.elim id fun hfee => ?_, ruleV1Holds_noChangeOutput_of_surplus_eq_zero⟩
  obtain ⟨_, _, _, _, hadd, _⟩ := (surplusToFee_iff ..).mp hfee
  exact absurd hadd haction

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

/-- Without a change output and under `addDustToFee`, rule V1 by the value of the inputs. Let the
successor be `s`, let its mode fee be at most `MAX_MONEY`, and let rule V0 hold without a change
output. Then rule V1 holds exactly when the surplus is 0, or the surplus is at most
`maxSurplusToFee` and the sum of the input totals is less than the payouts with the ZIP 233 amount,
plus the mode fee of the successor, plus its dust cutoff. -/
theorem ruleV1Holds_noChangeOutput_some_iff {s : Successor}
    (haction : ctx.settings.dustPolicy.action = .addDustToFee)
    (haux : ctx.modeFee s.toMode c.counts ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.noChangeOutput (some s))) :
    ctx.RuleV1Holds c (.noChangeOutput (some s)) ↔
      (ctx.surplus c (.noChangeOutput (some s)) = 0 ∨
        (ctx.surplus c (.noChangeOutput (some s)) ≤ ctx.settings.maxSurplusToFee ∧
          sumClasses c.totals < ctx.payouts.total + ctx.modeFee s.toMode c.counts +
            ctx.settings.dustPolicy.dustCutoff s)) := by
  have hbal := ruleV0_balance hv0
  have hfee : ctx.auxiliaryFee? (.noChangeOutput (some s)) c.counts =
      some ⟨ctx.modeFee s.toMode c.counts, haux⟩ := Zatoshis.ofNat?_of_le haux
  rw [ruleV1Holds_noChangeOutput_iff, hfee]
  refine or_congr_right ⟨fun ⟨_, hle, hlt⟩ => ⟨hle, ?_⟩, fun ⟨hle, hlt⟩ => ⟨haction, hle, ?_⟩⟩
  · dsimp only at hlt
    omega
  · dsimp only
    omega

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
`MAX_MONEY`; rule V1 does not hold without a change output; and the surplus in the change mode of
`s` is positive or the caller gave a change memo.

Conclusion: in the change mode of `s`, rules V0 and V1 hold, and the surplus is at least the dust
cutoff of `s`. The candidate can still fail the limit test or rule V2 in that change mode. -/
theorem ruleV1Holds_successor_of_not_ruleV1Holds {s : Successor}
    (haction : ctx.settings.dustPolicy.action = .addDustToFee)
    (hv0 : RuleV0 ctx c (.noChangeOutput (some s)))
    (hle : ctx.surplus c (.noChangeOutput (some s)) ≤ ctx.settings.maxSurplusToFee)
    (haux : ctx.modeFee s.toMode c.counts ≤ MAX_MONEY)
    (h : ¬ ctx.RuleV1Holds c (.noChangeOutput (some s)))
    (hvalue : ctx.settings.AllowsChangeValue (ctx.surplus c s.toMode)) :
    RuleV0 ctx c s.toMode ∧
      ctx.settings.dustPolicy.dustCutoff s ≤ ctx.surplus c s.toMode ∧
      ctx.RuleV1Holds c s.toMode := by
  rw [ruleV1Holds_noChangeOutput_some_iff haction haux hv0] at h
  have hv0' : RuleV0 ctx c s.toMode := by
    rw [ruleV0_iff]
    omega
  have hcutoff : ctx.settings.dustPolicy.dustCutoff s ≤ ctx.surplus c s.toMode := by
    unfold RuleContext.surplus
    omega
  exact ⟨hv0', hcutoff, s.ruleV1Admits_of_dustCutoff_le hcutoff hvalue _ _⟩

/-- The cases in which the wallet admits a positive surplus neither without a change output nor with
a transparent successor.

Hypotheses: rule V0 holds without a change output, for the transparent successor `o`; the surplus
without a change output is positive; and the mode fee with `o` is at most `MAX_MONEY`.

Conclusion: write `I` for the sum of the input totals, `P` for the payouts with the ZIP 233 amount,
and `F'` for the mode fee with `o`. Rule V1 does not hold without a change output, and rules V0 and
V1 do not both hold with `o`, exactly in one of three cases:

* the dust action is `reject`, and `I` is less than `P + F'` plus the dust cutoff of `o`;
* the dust action is `allowDustChange`, and `I` is less than `P + F'` plus the relay dust threshold
  of `o`;
* the dust action is `addDustToFee`, `I` is less than `P + F'` plus the dust cutoff of `o`, and the
  surplus without a change output is greater than `maxSurplusToFee`. -/
theorem not_ruleV1Holds_noChangeOutput_and_transparent_iff {o : TransparentChange}
    (hv0 : RuleV0 ctx c (.noChangeOutput (some (.transparent o))))
    (hpos : 0 < ctx.surplus c (.noChangeOutput (some (.transparent o))))
    (haux : ctx.modeFee (.transparent o) c.counts ≤ MAX_MONEY) :
    (¬ ctx.RuleV1Holds c (.noChangeOutput (some (.transparent o))) ∧
        ¬ (RuleV0 ctx c (.transparent o) ∧ ctx.RuleV1Holds c (.transparent o))) ↔
      ((ctx.settings.dustPolicy.action = .reject ∧
          sumClasses c.totals < ctx.payouts.total + ctx.modeFee (.transparent o) c.counts +
            ctx.settings.dustPolicy.transparentDustCutoff o) ∨
        (ctx.settings.dustPolicy.action = .allowDustChange ∧
          sumClasses c.totals < ctx.payouts.total + ctx.modeFee (.transparent o) c.counts +
            relayDustThreshold o.size) ∨
        (ctx.settings.dustPolicy.action = .addDustToFee ∧
          sumClasses c.totals < ctx.payouts.total + ctx.modeFee (.transparent o) c.counts +
            ctx.settings.dustPolicy.transparentDustCutoff o ∧
          ctx.settings.maxSurplusToFee <
            ctx.surplus c (.noChangeOutput (some (.transparent o))))) := by
  have hthreshold : (RuleV0 ctx c (.transparent o) ∧ ctx.RuleV1Holds c (.transparent o)) ↔
      ctx.payouts.total + ctx.modeFee (.transparent o) c.counts +
        transparentChangeThreshold ctx.settings.dustPolicy o ≤ sumClasses c.totals := by
    have hrule : ctx.RuleV1Holds c (.transparent o) ↔
        transparentChangeThreshold ctx.settings.dustPolicy o ≤ ctx.surplus c (.transparent o) :=
      Iff.rfl
    have hrelay := relayDustThreshold_le_transparentChangeThreshold ctx.settings.dustPolicy o
    have hrelayPos := relayDustThreshold_pos o.size
    rw [hrule, ruleV0_iff]
    unfold RuleContext.surplus
    omega
  rw [hthreshold]
  cases haction : ctx.settings.dustPolicy.action with
  | reject =>
    rw [ruleV1Holds_noChangeOutput_iff_of_ne_addDustToFee (by rw [haction]; exact nofun)]
    simp only [transparentChangeThreshold, haction, reduceCtorEq, false_and, or_false, true_and]
    omega
  | allowDustChange =>
    rw [ruleV1Holds_noChangeOutput_iff_of_ne_addDustToFee (by rw [haction]; exact nofun)]
    simp only [transparentChangeThreshold, haction, reduceCtorEq, false_and, or_false, false_or,
      true_and]
    omega
  | addDustToFee =>
    rw [ruleV1Holds_noChangeOutput_some_iff (s := .transparent o) haction haux hv0]
    simp only [transparentChangeThreshold, haction, reduceCtorEq, false_and, false_or, true_and,
      DustOutputPolicy.dustCutoff, Successor.toMode]
    omega

end InputSelection
