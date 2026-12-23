import InputSelection.Admissible

/-!
# Facts about admissible and sufficient candidates

This module holds facts about admissible and sufficient candidates, defined in the module
`Admissible`:

* rule V1 as the last rule: a candidate for which rules V3, V0 and V2 hold and whose input
  totals sum to at most `MAX_MONEY` is admissible exactly when rule V1 holds, also in the
  context with the dust action `allowDustChange` (`admissible_iff_ruleV1`,
  `admissible_withDustAction_allowDustChange`, `sufficient_withDustAction_allowDustChange`,
  `admissible_one_of_surplus_eq_zero`);
* sufficient candidates: their relation to admissible candidates for one change output and
  for a split (`sufficient_admissible` and the theorems after it);
* rule V1 for an admissible candidate (`admissible_applyRuleV1_isSome`,
  `admissible_ruleV2_of_applyRuleV1`);
* where an admissible candidate has outputs and spends (`admissible_changePool`,
  `admissible_outputCountIn_eq_zero`, `admissible_counts_eq_zero_of_notActive`).
-/

namespace InputSelection

/-! ## Rule V1 as the last rule -/

/-- Let rule V3 hold, let the sum of the input totals be at most `MAX_MONEY`, and let rules
V0 and V2 hold. Then the candidate is admissible exactly when rule V1 holds at the
surplus. -/
theorem admissible_iff_ruleV1 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hv3 : RuleV3 ctx c m) (hmax : sumClasses c.totals ≤ MAX_MONEY) (hv0 : RuleV0 ctx c m)
    (hv2 : ctx.RuleV2Holds c m) :
    Admissible ctx c m ↔ m.RuleV1Admits ctx.settings.dustPolicy (ctx.surplus c m) :=
  ⟨fun h => h.v1, fun h1 => ⟨hv3, hmax, hv0, hv2, h1⟩⟩

/-- One change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, and let rules V0
and V2 hold. Then the candidate is admissible in the context
`ctx.withDustAction .allowDustChange`, which differs from `ctx` only in the dust action. -/
theorem admissible_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one)) :
    Admissible (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨hv3, hmax, hv0, hv2, trivial⟩

/-- One change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, and let rules V0
and V2 hold. Then the candidate is sufficient in the context
`ctx.withDustAction .allowDustChange`, which differs from `ctx` only in the dust action. -/
theorem sufficient_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one)) :
    Sufficient (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨admissible_withDustAction_allowDustChange hv3 hmax hv0 hv2, Nat.zero_le _⟩

/-- One change output with the surplus 0. Let rule V3 hold for one change output in the
value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, let rules V0 and V2
hold, and let the surplus be 0. Then the candidate is admissible under every dust
action. -/
theorem admissible_one_of_surplus_eq_zero {ctx : RuleContext} {c : Candidate} {x : Pool}
    (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one))
    (hzero : ctx.surplus c (.shielded x .one) = 0) :
    Admissible ctx c (.shielded x .one) := by
  refine ⟨hv3, hmax, hv0, hv2, ?_⟩
  rw [ChangeMode.ruleV1Admits_iff_changeThreshold]
  exact Or.inr ⟨hzero, rfl⟩

/-! ## Sufficient candidates -/

/-- A sufficient candidate is admissible. -/
theorem sufficient_admissible {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Sufficient ctx c m) : Admissible ctx c m :=
  h.admissible

/-- An admissible candidate is sufficient, or its surplus is 0 and the change mode has one
change output. -/
theorem admissible_sufficient_or_surplus_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    Sufficient ctx c m ∨ (ctx.surplus c m = 0 ∧ m.IsOneOutput) := by
  have h1 := h.v1
  rw [ChangeMode.ruleV1Admits_iff_changeThreshold] at h1
  cases h1 with
  | inl hle => exact Or.inl ⟨h, hle⟩
  | inr hzero => exact Or.inr hzero

/-- One change output under `allowDustChange` or `addDustToFee`. Every candidate that is
admissible in one change output in the value pool `x` is sufficient in it. -/
theorem sufficient_of_admissible_one_of_ne_reject {ctx : RuleContext} {c : Candidate}
    {x : Pool} (haction : ctx.settings.dustPolicy.action ≠ .reject)
    (h : Admissible ctx c (.shielded x .one)) : Sufficient ctx c (.shielded x .one) := by
  refine ⟨h, ?_⟩
  rw [ChangeMode.changeThreshold_one_of_ne_reject haction x]
  exact Nat.zero_le _

/-- One change output under `reject`. A candidate that is admissible in one change output
in the value pool `x` is sufficient in it exactly when the surplus is at least the policy
dust threshold. -/
theorem sufficient_iff_one_reject {ctx : RuleContext} {c : Candidate} {x : Pool}
    (haction : ctx.settings.dustPolicy.action = .reject)
    (h : Admissible ctx c (.shielded x .one)) :
    Sufficient ctx c (.shielded x .one) ↔
      ctx.settings.dustPolicy.dustThreshold ≤ ctx.surplus c (.shielded x .one) := by
  rw [sufficient_iff, ChangeMode.changeThreshold_one_of_reject haction x]
  exact ⟨fun hs => hs.2, fun hle => ⟨h, hle⟩⟩

/-- One change output with the surplus 0. A candidate that is admissible in one change
output in the value pool `x`, with the surplus 0, is sufficient exactly when the dust
action is not `reject` or the policy dust threshold is 0. -/
theorem sufficient_one_of_surplus_eq_zero_iff {ctx : RuleContext} {c : Candidate} {x : Pool}
    (h : Admissible ctx c (.shielded x .one)) (hzero : ctx.surplus c (.shielded x .one) = 0) :
    Sufficient ctx c (.shielded x .one) ↔
      ¬ (ctx.settings.dustPolicy.action = .reject ∧
        0 < ctx.settings.dustPolicy.dustThreshold) := by
  by_cases haction : ctx.settings.dustPolicy.action = .reject
  · rw [sufficient_iff_one_reject haction h, hzero]
    constructor
    · intro hle ⟨_, hpos⟩
      omega
    · intro hnot
      have hT : ¬ 0 < ctx.settings.dustPolicy.dustThreshold := fun hpos => hnot ⟨haction, hpos⟩
      omega
  · exact ⟨fun _ ⟨hr, _⟩ => haction hr,
      fun _ => sufficient_of_admissible_one_of_ne_reject haction h⟩

/-- A split. A candidate is sufficient in the change outputs `.split s` in the value pool
`x` exactly when the candidate is admissible in them. -/
theorem sufficient_iff_admissible_split (ctx : RuleContext) (c : Candidate) (x : Pool)
    (s : Split) :
    Sufficient ctx c (.shielded x (.split s)) ↔ Admissible ctx c (.shielded x (.split s)) :=
  ⟨sufficient_admissible, fun h => ⟨h, h.v1⟩⟩

/-! ## Rule V1 for an admissible candidate -/

/-- For an admissible candidate, rule V1 returns a result for the mode fee and the
surplus. -/
theorem admissible_applyRuleV1_isSome {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Admissible ctx c m) :
    (m.applyRuleV1 ctx.settings (ctx.modeFee m c.counts) (ctx.surplus c m)).isSome :=
  (ChangeMode.applyRuleV1_isSome_iff ctx.settings m _ _).mpr h.v1

/-- For an admissible candidate, let `res` be the result of rule V1 for the mode fee and
the surplus. Then rule V2 holds when the change outputs together are worth
`res.changeValues.sum`. For every value pool, the rule of its closure state then holds for
the spends and the outputs in that value pool, with change outputs worth
`res.changeValues.sum`. -/
theorem admissible_ruleV2_of_applyRuleV1 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {res : RuleV1Result} (h : Admissible ctx c m)
    (hres : m.applyRuleV1 ctx.settings (ctx.modeFee m c.counts) (ctx.surplus c m) = some res) :
    RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination res.changeValues.sum := by
  cases m with
  | shielded x outputs => exact ruleV1_preserves_ruleV2 h.v2 hres

/-! ## Where an admissible candidate has outputs and spends -/

/-- The change of an admissible candidate. Let the fact `ListedFirstStageSource` hold for
the context `ctx`, and let `c` be admissible in `m`. If the change of `m` goes to the value
pool `x`, then `x` is open, or `x` is in the first stage of closure and is a source value
pool of `c`. -/
theorem admissible_changePool {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hfirst : ctx.ListedFirstStageSource) (h : Admissible ctx c m) :
    ∀ x, changePool m.destination = some x →
      ctx.closures x = .notClosed ∨ (ctx.closures x = .firstStage ∧ 0 < c.counts (.notes x)) := by
  intro x hdest
  have hv2 : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := h.v2 x
  cases hstate : ctx.closures x with
  | notClosed => exact Or.inl rfl
  | firstStage =>
    obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed h.v3 hdest
    have hsource := hfirst c.sources m' hmem x hdest' hstate
    exact Or.inr ⟨rfl, (Candidate.sources_eq_true_iff c x).mp hsource⟩
  | secondStage =>
    obtain ⟨_, hne⟩ := (ruleV2At_secondStage_iff hstate).mp hv2
    exact absurd hdest hne
  | notActive =>
    obtain ⟨_, _, hne⟩ := (ruleV2At_notActive_iff hstate).mp hv2
    exact absurd hdest hne

/-- An admissible candidate has no output in a value pool in the second stage of closure
or not active. If `c` is admissible in `m`, and the value pool `x` is in the second stage
of closure or not active, then `ctx.payouts.outputCountIn m.destination x = 0`. -/
theorem admissible_outputCountIn_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ∀ x, (ctx.closures x = .secondStage ∨ ctx.closures x = .notActive) →
      ctx.payouts.outputCountIn m.destination x = 0 := by
  intro x hx
  have hv2 : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := h.v2 x
  cases hx with
  | inl hsecond =>
    obtain ⟨hq, hne⟩ := (ruleV2At_secondStage_iff hsecond).mp hv2
    exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩
  | inr hinactive =>
    obtain ⟨_, hq, hne⟩ := (ruleV2At_notActive_iff hinactive).mp hv2
    exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- An admissible candidate spends nothing from a value pool that is not active. If `c` is
admissible in `m`, and the value pool `x` is not active, then `c.counts (.notes x) = 0`. -/
theorem admissible_counts_eq_zero_of_notActive {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ∀ x, ctx.closures x = .notActive → c.counts (.notes x) = 0 := by
  intro x hx
  obtain ⟨hn, _, _⟩ := (ruleV2At_notActive_iff hx).mp (h.v2 x)
  exact hn

end InputSelection
