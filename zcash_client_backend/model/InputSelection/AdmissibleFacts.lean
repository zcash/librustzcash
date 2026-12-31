import InputSelection.Admissible

/-!
# Facts about admissible and sufficient candidates

This module holds facts about admissible and sufficient candidates, defined in the module
`Admissible`:

* rule V1 as the last rule: a candidate for which rules V3, V0 and V2 hold and whose input totals
  sum to at most `MAX_MONEY` is admissible exactly when rule V1 holds, also in the context with the
  dust action `allowDustChange` (`admissible_iff_ruleV1`,
  `admissible_withDustAction_allowDustChange`, `sufficient_withDustAction_allowDustChange`,
  `admissible_transparent_allowDustChange_iff`, `admissible_one_of_surplus_eq_zero`);
* sufficient candidates: their relation to admissible candidates for one shielded change output, for
  a split and for transparent change (`sufficient_admissible` and the theorems after it);
* rule V1 for an admissible candidate (`admissible_ruleV1Result?_isSome`);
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
    Admissible ctx c m ↔ ctx.RuleV1Holds c m :=
  ⟨fun h => h.v1, fun h1 => ⟨hv3, hmax, hv0, hv2, h1⟩⟩

/-- One shielded change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, let rules V0 and V2
hold, and let the surplus be positive or the caller give a change memo. Then the candidate is
admissible in the context `ctx.withDustAction .allowDustChange`, which differs from `ctx` only in
the dust action. -/
theorem admissible_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one))
    (hvalue : ctx.settings.AllowsChangeValue (ctx.surplus c (.shielded x .one))) :
    Admissible (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨hv3, hmax, hv0, hv2, hvalue, trivial⟩

/-- One shielded change output under `allowDustChange`. Let rule V3 hold for one change output in
the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, let rules V0 and V2
hold, and let the surplus be positive or the caller give a change memo. Then the candidate is
sufficient in the context `ctx.withDustAction .allowDustChange`, which differs from `ctx` only in
the dust action. -/
theorem sufficient_withDustAction_allowDustChange {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one))
    (hvalue : ctx.settings.AllowsChangeValue (ctx.surplus c (.shielded x .one))) :
    Sufficient (ctx.withDustAction .allowDustChange) c (.shielded x .one) :=
  ⟨admissible_withDustAction_allowDustChange hv3 hmax hv0 hv2 hvalue,
    changeThreshold_allowDustChange_le hvalue⟩

/-- Transparent change under `allowDustChange`. Let rule V3 hold for the transparent change output
`o`, let the sum of the input totals be at most `MAX_MONEY`, and let rules V0 and V2 hold. Then the
candidate is admissible in the context `ctx.withDustAction .allowDustChange`, which differs from
`ctx` only in the dust action, exactly when the surplus is at least the relay dust threshold of `o`.
-/
theorem admissible_transparent_allowDustChange_iff {ctx : RuleContext} {c : Candidate}
    {o : TransparentChange} (hv3 : RuleV3 ctx c (.transparent o))
    (hmax : sumClasses c.totals ≤ MAX_MONEY) (hv0 : RuleV0 ctx c (.transparent o))
    (hv2 : ctx.RuleV2Holds c (.transparent o)) :
    Admissible (ctx.withDustAction .allowDustChange) c (.transparent o) ↔
      relayDustThreshold o.size ≤ ctx.surplus c (.transparent o) :=
  ⟨fun h => ChangeMode.relayDustThreshold_le_of_ruleV1Admits h.v1,
    fun hle => ⟨hv3, hmax, hv0, hv2, hle⟩⟩

/-- One shielded change output with the surplus 0 and a change memo. Let rule V3 hold for one change
output in the value pool `x`, let the sum of the input totals be at most `MAX_MONEY`, let rules V0
and V2 hold, let the caller give a change memo, and let the surplus be 0. Then the candidate is
admissible under every dust action. -/
theorem admissible_one_of_surplus_eq_zero {ctx : RuleContext} {c : Candidate} {x : Pool}
    (hv3 : RuleV3 ctx c (.shielded x .one)) (hmax : sumClasses c.totals ≤ MAX_MONEY)
    (hv0 : RuleV0 ctx c (.shielded x .one)) (hv2 : ctx.RuleV2Holds c (.shielded x .one))
    (hmemo : ctx.settings.hasMemo = true) (hzero : ctx.surplus c (.shielded x .one) = 0) :
    Admissible ctx c (.shielded x .one) := by
  exact ⟨hv3, hmax, hv0, hv2,
    (ChangeMode.ruleV1Admits_iff_changeThreshold (m := .shielded x .one) trivial _ _ _ _).mpr
      (Or.inr ⟨hzero, rfl, hmemo⟩)⟩

/-! ## Sufficient candidates -/

/-- A sufficient candidate is admissible. -/
theorem sufficient_admissible {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Sufficient ctx c m) : Admissible ctx c m :=
  h.admissible

/-- A change mode in which some candidate is sufficient has a change threshold that is an amount:
the surplus of the candidate is at least the change threshold and at most `MAX_MONEY`. -/
theorem changeThreshold?_isSome_of_sufficient {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Sufficient ctx c m) : (m.changeThreshold? ctx.settings).isSome := by
  have hsurplus := admissible_modeFee_add_surplus_le_maxMoney h.admissible
  obtain ⟨threshold, hthreshold, hle⟩ := (ChangeMode.meetsThreshold_iff ..).mp h.meetsThreshold
  unfold ChangeMode.changeThreshold?
  rw [hthreshold]
  exact (Zatoshis.ofNat?_isSome_iff _).mpr
    (Nat.le_trans hle (Nat.le_trans (Nat.le_add_left _ _) hsurplus))

/-- An admissible candidate is sufficient, or its surplus is 0, the change mode has one shielded
change output and the caller gave a change memo, or the change mode has no change output. -/
theorem admissible_sufficient_or_surplus_eq_zero {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    Sufficient ctx c m ∨
      (ctx.surplus c m = 0 ∧ m.IsOneShieldedOutput ∧ ctx.settings.hasMemo = true) ∨
      ¬ m.HasChangeOutput := by
  by_cases hchange : m.HasChangeOutput
  · cases (ChangeMode.ruleV1Admits_iff_changeThreshold hchange _ _ _ _).mp h.v1 with
    | inl hle => exact Or.inl ⟨h, hle⟩
    | inr hzero => exact Or.inr (Or.inl hzero)
  · exact Or.inr (Or.inr hchange)

/-- A change mode with a sufficient candidate has a change output. -/
theorem Sufficient.hasChangeOutput {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Sufficient ctx c m) : m.HasChangeOutput :=
  h.meetsThreshold.hasChangeOutput

/-- One shielded change output without a change memo. Every candidate that is admissible in one
change output in the value pool `x` is sufficient in it, under every dust action. -/
theorem sufficient_of_admissible_one_of_not_hasMemo {ctx : RuleContext} {c : Candidate}
    {x : Pool} (hmemo : ctx.settings.hasMemo = false)
    (h : Admissible ctx c (.shielded x .one)) : Sufficient ctx c (.shielded x .one) :=
  ⟨h, (ruleV1Admits_iff_of_not_hasMemo hmemo .one _).mp h.v1⟩

/-- One shielded change output under `allowDustChange` or `addDustToFee`. Every candidate that is
admissible in one change output in the value pool `x` is sufficient in it. -/
theorem sufficient_of_admissible_one_of_ne_reject {ctx : RuleContext} {c : Candidate}
    {x : Pool} (haction : ctx.settings.dustPolicy.action ≠ .reject)
    (h : Admissible ctx c (.shielded x .one)) : Sufficient ctx c (.shielded x .one) := by
  cases hmemo : ctx.settings.hasMemo with
  | true => exact ⟨h, (ChangeMode.meetsThreshold_iff ..).mpr
      ⟨0, ChangeMode.changeThreshold_one_of_ne_reject hmemo haction x, Nat.zero_le _⟩⟩
  | false => exact sufficient_of_admissible_one_of_not_hasMemo hmemo h

/-- One shielded change output under `reject`. A candidate that is admissible in one change output
in the value pool `x` is sufficient in it exactly when the surplus is at least the policy dust
threshold. -/
theorem sufficient_iff_one_reject {ctx : RuleContext} {c : Candidate} {x : Pool}
    (haction : ctx.settings.dustPolicy.action = .reject)
    (h : Admissible ctx c (.shielded x .one)) :
    Sufficient ctx c (.shielded x .one) ↔
      ctx.settings.dustPolicy.dustThreshold ≤ ctx.surplus c (.shielded x .one) := by
  cases hmemo : ctx.settings.hasMemo with
  | true =>
    rw [sufficient_iff, ChangeMode.meetsThreshold_iff,
      ChangeMode.changeThreshold_one_of_reject hmemo haction x]
    exact ⟨fun ⟨_, _, ht, hle⟩ => Option.some.inj ht ▸ hle, fun hle => ⟨h, _, rfl, hle⟩⟩
  | false =>
    obtain ⟨hvalue, hrow⟩ := h.v1
    rw [haction] at hrow
    have hpos := hvalue.resolve_right (Bool.eq_false_iff.mp hmemo)
    exact ⟨fun _ => hrow.resolve_left (Nat.ne_of_gt hpos),
      fun _ => sufficient_of_admissible_one_of_not_hasMemo hmemo h⟩

/-- One shielded change output with the surplus 0. A candidate that is admissible in one change
output in the value pool `x`, with the surplus 0, is sufficient exactly when the dust action is not
`reject` or the policy dust threshold is 0. -/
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

/-- Transparent change. A candidate is sufficient in the transparent change output `o` exactly when
the candidate is admissible in it. -/
theorem sufficient_iff_admissible_transparent (ctx : RuleContext) (c : Candidate)
    (o : TransparentChange) :
    Sufficient ctx c (.transparent o) ↔ Admissible ctx c (.transparent o) :=
  ⟨sufficient_admissible, fun h => ⟨h, h.v1⟩⟩

/-! ## Rule V1 for an admissible candidate -/

/-- For an admissible candidate, rule V1 returns a result for the mode fee and the
surplus. -/
theorem admissible_ruleV1Result?_isSome {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (h : Admissible ctx c m) :
    (ctx.ruleV1Result? c m).isSome :=
  (ctx.ruleV1Result?_isSome_iff c m).mpr h.v1

/-! ## Where an admissible candidate has outputs and spends -/

/-- The change of an admissible candidate. Let the fact `ListedFirstStageOnlySource` hold for the
context `ctx`, and let `c` be admissible in `m`. If the change of `m` goes to the value pool `x`,
then `x` is open, or `x` is in the first stage of closure and is a source value pool of `c`. -/
theorem admissible_changePool {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hfirst : ctx.ListedFirstStageOnlySource) (h : Admissible ctx c m) :
    ∀ x, changePool m.destination = some x →
      ctx.closures x = .notClosed ∨ (ctx.closures x = .firstStage ∧ 0 < c.counts (.notes x)) := by
  intro x hdest
  have hv2 : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := h.v2 x
  cases hstate : ctx.closures x with
  | notClosed => exact Or.inl rfl
  | firstStage =>
    obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed h.v3 hdest
    have hsource := (hfirst c.sourceSummary m' hmem x hdest' hstate).pools_eq_true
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
