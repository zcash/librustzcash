import InputSelection.Surplus

/-!
# Rule V2 at the surplus, admissible and sufficient candidates

This module defines rule V2 at the surplus of a candidate in a change mode, the first value
pool in the pool order at which rule V2 fails, and when a candidate is admissible or
sufficient in a change mode. Rules V3 and V0 and the surplus are in the module `Surplus`.

* A candidate is admissible in a change mode when rule V3 holds, the sum of the input
  totals is at most `MAX_MONEY`, and rules V0, V2 and V1 hold, with rule V2 and rule V1
  at the surplus.
* A candidate is sufficient in a change mode when the candidate is admissible in the
  change mode and the surplus is at least the change threshold of the change mode.

The wallet applies the rules in the order V3, V0, V2, V1, and reports the first rule that
fails. After rule V3 and before rule V0, the wallet computes the mode fee and tests that
the sum of the input totals is at most `MAX_MONEY`. Only the reported failure depends on
the order. A candidate is admissible when all the conditions hold, in every order.

The wallet applies the rules only to candidates with two properties. First, the caller
permits the wallet to spend from each source value pool, and each source value pool is
usable. Second, the spend counts and the input totals agree. Neither property is part of
any of the rules. The theorems that need them take them as hypotheses.

The module also holds rule V2 by its forms, under the guarantees of the context and for a candidate
whose spend counts and input totals agree, whose source value pools are all usable, and that passes
rules V3 and V0 (`ruleV2_iff_forms_of_ruleV3`, with the lemmas before it). Under the guarantees of
the context, rule V2 for a candidate whose source value pools are all usable and that passes rule V3
fails only at a value pool in the first stage of closure (`closures_eq_firstStage_of_not_ruleV2At`).

Under the guarantees of the context, a closed value pool holds no payment. Let every source value
pool of a candidate be usable, and let rule V3 hold. Then rule V2 holds at every value pool to which
the change does not go (`ruleV2At_of_changePool_ne`), and rule V2 holds at every value pool when the
change goes to no value pool in the first stage of closure (`ruleV2_of_changePool_ne_firstStage`).
Let the change go to a value pool in the first stage of closure. Let the spend counts and the input
totals of the candidate agree, and let rule V0 hold. Then rule V2 holds exactly when the input
totals of the input classes other than the notes of that value pool sum to less than the payouts
with the ZIP 233 amount, plus the mode fee (`ruleV2Holds_iff_of_changePool_firstStage`).
-/

namespace InputSelection

/-! ## Rules V2 and V1 at the surplus -/

/-- Rule V2 at the surplus, for a candidate in a change mode. The argument `ctx` is the
context, `c` is the candidate, and `m` is the change mode. The proposition is rule V2
under the closure states `ctx.closures`, for the spend counts `c.counts`, the input totals
`c.totals`, the payouts `ctx.payouts`, the change destination `m.destination` and the
surplus `ctx.surplus c m`. -/
def RuleContext.RuleV2Holds (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m)

/-- Rule V2 at the surplus is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (ctx.RuleV2Holds c m) :=
  inferInstanceAs (Decidable
    (RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination (ctx.surplus c m)))

/-- Rule V1 at the surplus, for a candidate in a change mode. The argument `ctx` is the context, `c`
is the candidate, and `m` is the change mode. The proposition is that rule V1 for `m` admits the
surplus `ctx.surplus c m`, for the settings of `ctx`, the auxiliary fee
`ctx.auxiliaryFee? m c.counts` and the mode fee `ctx.modeFee m c.counts`. -/
def RuleContext.RuleV1Holds (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  m.RuleV1Admits ctx.settings (ctx.auxiliaryFee? m c.counts) (ctx.modeFee m c.counts)
    (ctx.surplus c m)

/-- Rule V1 at the surplus is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (ctx.RuleV1Holds c m) :=
  inferInstanceAs (Decidable (m.RuleV1Admits ctx.settings (ctx.auxiliaryFee? m c.counts)
    (ctx.modeFee m c.counts) (ctx.surplus c m)))

/-- The result of rule V1 at the mode fee and the surplus. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The result is that of `m.applyRuleV1` for the settings of
`ctx`, the auxiliary fee `ctx.auxiliaryFee? m c.counts`, the mode fee `ctx.modeFee m c.counts` and
the surplus `ctx.surplus c m`. -/
def RuleContext.ruleV1Result? (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Option RuleV1Result :=
  m.applyRuleV1 ctx.settings (ctx.auxiliaryFee? m c.counts) (ctx.modeFee m c.counts)
    (ctx.surplus c m)

/-- `ctx.ruleV1Result? c m` is the result of `m.applyRuleV1` for the settings of `ctx`, the
auxiliary fee, the mode fee and the surplus. -/
theorem RuleContext.ruleV1Result?_eq (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    ctx.ruleV1Result? c m =
      m.applyRuleV1 ctx.settings (ctx.auxiliaryFee? m c.counts) (ctx.modeFee m c.counts)
        (ctx.surplus c m) :=
  rfl

/-- Rule V1 at the mode fee and the surplus returns a result exactly when rule V1 holds at the
surplus. -/
theorem RuleContext.ruleV1Result?_isSome_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    (ctx.ruleV1Result? c m).isSome ↔ ctx.RuleV1Holds c m :=
  ChangeMode.applyRuleV1_isSome_iff ctx.settings m _ _ _

/-- The first value pool in the pool order at which rule V2 fails. The argument `ctx` is
the context, `c` is the candidate, `m` is the change mode, and `r` is the surplus. The
result is `some x` for the first value pool `x` of `Pool.all` for which
`RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x` does not hold, and
`none` when rule V2 holds at every value pool. -/
def RuleContext.firstRuleV2Failure? (ctx : RuleContext) (c : Candidate) (m : ChangeMode)
    (r : Nat) : Option Pool :=
  Pool.first? fun x =>
    !decide (RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x)

/-- `ctx.firstRuleV2Failure? c m r` is `none` exactly when rule V2 holds for the surplus
`r`. -/
theorem RuleContext.firstRuleV2Failure?_eq_none_iff (ctx : RuleContext) (c : Candidate)
    (m : ChangeMode) (r : Nat) :
    ctx.firstRuleV2Failure? c m r = none ↔
      RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination r := by
  unfold firstRuleV2Failure? RuleV2
  rw [Pool.first?_eq_none_iff]
  simp only [Bool.not_eq_eq_eq_not, Bool.not_false, decide_eq_true_eq]

/-- `ctx.firstRuleV2Failure? c m r` is `some x` exactly when rule V2 for the surplus `r`
fails at `x` and holds at every value pool before `x` in the pool order. -/
theorem RuleContext.firstRuleV2Failure?_eq_some_iff (ctx : RuleContext) (c : Candidate)
    (m : ChangeMode) (r : Nat) (x : Pool) :
    ctx.firstRuleV2Failure? c m r = some x ↔
      (¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x ∧
        ∀ y, y.index < x.index →
          RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r y) := by
  unfold firstRuleV2Failure?
  rw [Pool.first?_eq_some_iff]
  simp only [Bool.not_eq_eq_eq_not, Bool.not_true, Bool.not_false, decide_eq_false_iff_not,
    decide_eq_true_eq]

/-! ## Admissible and sufficient candidates -/

/-- A candidate is admissible in a change mode. The argument `ctx` is the context, `c` is
the candidate, and `m` is the change mode. The proposition is that five conditions hold.
They are listed in the order in which the wallet tests them:

* rule V3: `RuleV3 ctx c m`;
* the sum of the input totals is at most `MAX_MONEY`: `sumClasses c.totals ≤ MAX_MONEY`;
* rule V0: `RuleV0 ctx c m`;
* rule V2 at the surplus: `ctx.RuleV2Holds c m`;
* rule V1 at the surplus: `ctx.RuleV1Holds c m`. -/
structure Admissible (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop where
  /-- Rule V3 holds. -/
  v3 : RuleV3 ctx c m
  /-- The sum of the input totals is at most `MAX_MONEY`. -/
  inRange : sumClasses c.totals ≤ MAX_MONEY
  /-- Rule V0 holds. -/
  v0 : RuleV0 ctx c m
  /-- Rule V2 holds at the surplus. -/
  v2 : ctx.RuleV2Holds c m
  /-- Rule V1 holds at the surplus. -/
  v1 : ctx.RuleV1Holds c m

/-- A candidate is admissible exactly when rule V3 holds, the sum of the input totals is
at most `MAX_MONEY`, and rules V0, V2 and V1 hold. -/
theorem admissible_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Admissible ctx c m ↔
      (RuleV3 ctx c m ∧ sumClasses c.totals ≤ MAX_MONEY ∧ RuleV0 ctx c m ∧
        ctx.RuleV2Holds c m ∧ ctx.RuleV1Holds c m) := by
  constructor
  · intro h
    exact ⟨h.v3, h.inRange, h.v0, h.v2, h.v1⟩
  · intro ⟨h3, hmax, h0, h2, h1⟩
    exact ⟨h3, hmax, h0, h2, h1⟩

/-- Admissibility is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (Admissible ctx c m) :=
  decidable_of_iff _ (admissible_iff ctx c m).symm

/-- Range lemma for an admissible candidate. If `c` is admissible in `m`, then
`ctx.modeFee m c.counts + ctx.surplus c m` is at most `MAX_MONEY`. -/
theorem admissible_modeFee_add_surplus_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) :
    ctx.modeFee m c.counts + ctx.surplus c m ≤ MAX_MONEY :=
  ruleV0_modeFee_add_surplus_le_maxMoney h.inRange h.v0

/-- Range lemma for the mode fee of an admissible candidate. If `c` is admissible in `m`,
then `ctx.modeFee m c.counts` is at most `MAX_MONEY`. -/
theorem admissible_modeFee_le_maxMoney {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} (h : Admissible ctx c m) : ctx.modeFee m c.counts ≤ MAX_MONEY := by
  have hle := admissible_modeFee_add_surplus_le_maxMoney h
  omega

/-- A candidate is sufficient in a change mode. The argument `ctx` is the context, `c` is the
candidate, and `m` is the change mode. The proposition is that `c` is admissible in `m`, and the
surplus `ctx.surplus c m` is at least the change threshold of `m` (`ChangeMode.MeetsThreshold`). -/
structure Sufficient (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop where
  /-- The candidate is admissible in the change mode. -/
  admissible : Admissible ctx c m
  /-- The surplus is at least the change threshold. -/
  meetsThreshold : m.MeetsThreshold ctx.settings (ctx.surplus c m)

/-- A candidate is sufficient exactly when the candidate is admissible and the surplus is
at least the change threshold. -/
theorem sufficient_iff (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Sufficient ctx c m ↔
      (Admissible ctx c m ∧ m.MeetsThreshold ctx.settings (ctx.surplus c m)) := by
  constructor
  · intro h
    exact ⟨h.admissible, h.meetsThreshold⟩
  · intro ⟨ha, hle⟩
    exact ⟨ha, hle⟩

/-- Sufficiency is decidable. -/
instance (ctx : RuleContext) (c : Candidate) (m : ChangeMode) :
    Decidable (Sufficient ctx c m) :=
  decidable_of_iff _ (sufficient_iff ctx c m).symm

/-! ## Rule V2 by the forms -/

/-- Second stage of closure. Let the facts `NoClosedPoolPayment`, `ReceiveChangeUsable`
and `ListedCanReceiveChange` hold for the context `ctx`, and let rule V3 hold. Then, for
every value pool `x` in the second stage of closure, `ctx.payouts.paymentCount x = 0`, and
the change of `m` does not go to `x`. -/
theorem ruleV3_secondStage {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hnopay : ctx.NoClosedPoolPayment) (hrecv : ctx.ReceiveChangeUsable)
    (hlisted : ctx.ListedCanReceiveChange) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .secondStage →
      ctx.payouts.paymentCount x = 0 ∧ changePool m.destination ≠ some x := by
  intro x hx
  refine ⟨hnopay x (Or.inr hx), ?_⟩
  intro hdest
  obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
  obtain ⟨_, hnotSecond⟩ := hrecv x (hlisted c.sourceSummary m' hmem x hdest')
  exact hnotSecond hx

/-- A value pool that is not usable. Let the facts `PaymentsUsable`, `ReceiveChangeUsable` and
`ListedCanReceiveChange` hold for the context `ctx`. Let every source value pool of `c` be usable,
and let rule V3 hold. Then, for every value pool `x` that is not usable, `c.counts (.notes x) = 0`,
`ctx.payouts.paymentCount x = 0`, and the change of `m` does not go to `x`. -/
theorem ruleV3_notUsable {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hpay : ctx.PaymentsUsable) (hrecv : ctx.ReceiveChangeUsable)
    (hlisted : ctx.ListedCanReceiveChange) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.usable x = false →
      c.counts (.notes x) = 0 ∧ ctx.payouts.paymentCount x = 0 ∧
        changePool m.destination ≠ some x := by
  intro x hx
  have hnotUsable : ctx.usable x ≠ true := by rw [hx]; exact Bool.false_ne_true
  refine ⟨?_, ?_, ?_⟩
  · by_cases hpos : 0 < c.counts (.notes x)
    · exact absurd (husable x hpos) hnotUsable
    · omega
  · by_cases hpos : 0 < ctx.payouts.paymentCount x
    · exact absurd (hpay x hpos) hnotUsable
    · omega
  · intro hdest
    obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
    obtain ⟨hu, _⟩ := hrecv x (hlisted c.sourceSummary m' hmem x hdest')
    exact hnotUsable hu

/-- The state "not active". Let the facts `UsableActive`, `PaymentsUsable`,
`ReceiveChangeUsable` and `ListedCanReceiveChange` hold for the context `ctx`. Let every
source value pool of `c` be usable, and let rule V3 hold. Then, for every value pool `x`
that is not active, `c.counts (.notes x) = 0`, `ctx.payouts.paymentCount x = 0`, and the change of
`m` does not go to `x`. -/
theorem ruleV3_notActive {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hactive : ctx.UsableActive) (hpay : ctx.PaymentsUsable)
    (hrecv : ctx.ReceiveChangeUsable) (hlisted : ctx.ListedCanReceiveChange)
    (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .notActive →
      c.counts (.notes x) = 0 ∧ ctx.payouts.paymentCount x = 0 ∧
        changePool m.destination ≠ some x := by
  intro x hx
  have hnotUsable : ctx.usable x = false :=
    Bool.eq_false_iff.mpr fun hu => hactive x hu hx
  exact ruleV3_notUsable hpay hrecv hlisted husable hv3 x hnotUsable

/-- First stage of closure. Let the fact `ListedFirstStageSource` hold for the context
`ctx`, let the spend counts and the input totals of `c` agree, and let rule V3 hold. Then,
for every value pool `x` in the first stage of closure that the change of `m` goes to,
`0 < c.totals (.notes x)`. -/
theorem ruleV3_firstStage_source {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hfirst : ctx.ListedFirstStageSource) (hagree : c.CountsAgree) (hv3 : RuleV3 ctx c m) :
    ∀ x, ctx.closures x = .firstStage → changePool m.destination = some x →
      0 < c.totals (.notes x) := by
  intro x hx hdest
  obtain ⟨m', hmem, hdest'⟩ := ruleV3_listed hv3 hdest
  have hsource := hfirst c.sourceSummary m' hmem x hdest' hx
  rw [Candidate.pools_sourceSummary, Candidate.sources_eq_true_iff] at hsource
  exact (hagree.totals_pos_iff (.notes x)).mpr hsource

/-- Rule V2 by the forms, for a candidate in a change mode. Let `ctx.Guarantees` hold, let
the spend counts and the input totals of `c` agree, let every source value pool of `c` be
usable, and let rules V3 and V0 hold. Then the four hypotheses of `ruleV2_iff_forms` hold.
So rule V2 at the surplus holds exactly when the forms
`RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts)`
hold: for every value pool `x` in the first stage of closure,

* if the change does not go to `x`, then the condition of form 1 holds:
  `ctx.payouts.paymentValue x = 0 ∨ ctx.payouts.paymentValue x < c.totals (.notes x)`;
* if the change goes to `x`, then the inequality of forms 2 and 3 holds:
  `sumClassesExcept c.totals (.notes x) < ctx.payouts.outflowExcept (ctx.modeFee m c.counts) x`. -/
theorem ruleV2_iff_forms_of_ruleV3 {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hguar : ctx.Guarantees) (hagree : c.CountsAgree) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hv0 : RuleV0 ctx c m) :
    ctx.RuleV2Holds c m ↔
      RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts) :=
  ruleV2_iff_forms (ruleV0_balance hv0)
    (ruleV3_secondStage hguar.noClosedPoolPayment hguar.receiveChangeUsable
      hguar.listedCanReceiveChange hv3)
    (ruleV3_notActive hguar.usableActive hguar.paymentsUsable hguar.receiveChangeUsable
      hguar.listedCanReceiveChange husable hv3)
    (ruleV3_firstStage_source hguar.listedFirstStageSource hagree hv3)

/-- Rule V2 fails only in the first stage of closure. Let `ctx.Guarantees` hold, let every source
value pool of `c` be usable, and let rule V3 hold. If rule V2 fails at the value pool `x` for the
surplus `r`, then `x` is in the first stage of closure. -/
theorem closures_eq_firstStage_of_not_ruleV2At {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {r : Nat} {x : Pool} (hguar : ctx.Guarantees)
    (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m)
    (h : ¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x) :
    ctx.closures x = .firstStage := by
  cases hx : ctx.closures x with
  | notClosed =>
    apply absurd _ h
    unfold RuleV2At
    rw [hx]
    trivial
  | firstStage => rfl
  | secondStage =>
    obtain ⟨hq, hdest⟩ := ruleV3_secondStage hguar.noClosedPoolPayment
      hguar.receiveChangeUsable hguar.listedCanReceiveChange hv3 x hx
    exact absurd (ruleV2At_secondStage hx hq hdest) h
  | notActive =>
    exact absurd ((ruleV2At_notActive_iff hx).mpr (ruleV3_notActive hguar.usableActive
      hguar.paymentsUsable hguar.receiveChangeUsable hguar.listedCanReceiveChange husable hv3
      x hx)) h

/-! ## Rule V2 without a payment in a closed value pool -/

/-- Rule V2 holds at every value pool to which the change does not go. Let `ctx.Guarantees` hold for
the context `ctx`, let every source value pool of the candidate `c` be usable, and let rule V3 hold
for `c` in the change mode `m`. If the change of `m` does not go to the value pool `x`, then rule V2
holds at `x`, for every surplus `r` and whatever the input totals of `c`. -/
theorem ruleV2At_of_changePool_ne {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m)
    (hdest : changePool m.destination ≠ some x) (r : Nat) :
    RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination r x := by
  apply Decidable.byContradiction
  intro h
  have hx := closures_eq_firstStage_of_not_ruleV2At hguar husable hv3 h
  exact h (ruleV2At_form1_of_paymentValue_eq_zero hx hdest
    (hguar.noClosedPoolPayment.paymentValue_eq_zero (Or.inl hx)))

/-- Rule V2 holds when the change goes to no value pool in the first stage of closure. Let
`ctx.Guarantees` hold for the context `ctx`, let every source value pool of the candidate `c` be
usable, and let rule V3 hold for `c` in the change mode `m`. Let no value pool `x` to which the
change of `m` goes be in the first stage of closure. Then rule V2 holds, for every surplus `r`. The
last hypothesis holds for a change mode without a shielded change output, and for a change mode
whose change goes to an open value pool. -/
theorem ruleV2_of_changePool_ne_firstStage {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m)
    (hdest : ∀ x, changePool m.destination = some x → ctx.closures x ≠ .firstStage) (r : Nat) :
    RuleV2 ctx.closures c.counts c.totals ctx.payouts m.destination r := by
  intro x
  apply Decidable.byContradiction
  intro h
  have hx := closures_eq_firstStage_of_not_ruleV2At hguar husable hv3 h
  exact h (ruleV2At_of_changePool_ne hguar husable hv3 (fun hd => hdest x hd hx) r)

/-- Rule V2 when the change goes to a value pool in the first stage of closure.

Hypotheses: `ctx.Guarantees` holds for the context `ctx`; the spend counts and the input totals of
the candidate `c` agree; every source value pool of `c` is usable; rules V3 and V0 hold for `c` in
the change mode `m`; and the change of `m` goes to the value pool `x` in the first stage of closure.

Conclusion: rule V2 at the surplus holds exactly when
`sumClassesExcept c.totals (.notes x) < ctx.payouts.total + ctx.modeFee m c.counts`: the input
totals of the input classes other than the notes of `x` sum to less than the payouts, with the ZIP
233 amount, plus the mode fee. This is the inequality of forms 2 and 3 for a value pool that holds
no payment. When these input totals sum to 0, it is
`0 < ctx.payouts.total + ctx.modeFee m c.counts`. -/
theorem ruleV2Holds_iff_of_changePool_firstStage {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees) (hagree : c.CountsAgree)
    (husable : ctx.SourcesUsable c) (hv3 : RuleV3 ctx c m) (hv0 : RuleV0 ctx c m)
    (hx : ctx.closures x = .firstStage) (hdest : changePool m.destination = some x) :
    ctx.RuleV2Holds c m ↔
      sumClassesExcept c.totals (.notes x) < ctx.payouts.total + ctx.modeFee m c.counts := by
  rw [← Payouts.outflowExcept_of_paymentValue_eq_zero
      (hguar.noClosedPoolPayment.paymentValue_eq_zero (Or.inl hx)),
    ← ruleV2At_forms2and3_iff (n := c.counts) hx hdest
      (ruleV3_firstStage_source hguar.listedFirstStageSource hagree hv3 x hx hdest)
      (ruleV0_balance hv0)]
  refine ⟨fun h => h x, fun h y => ?_⟩
  by_cases hy : changePool m.destination = some y
  · rw [hdest, Option.some.injEq] at hy
    rw [← hy]
    exact h
  · exact ruleV2At_of_changePool_ne hguar husable hv3 hy _

end InputSelection
