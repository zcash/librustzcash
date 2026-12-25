import InputSelection.BaseList
import InputSelection.ModeRuleV1

/-!
# The change mode for an excess

This module is about a request that takes an exact amount from a value pool, and returns what its
notes are worth above the amount. The wallet spends notes that are worth at least the amount. What
the notes are worth above the amount is the excess. This module defines what the wallet does with an
excess (`ExcessUse`, `excessUse?`). The wallet leaves the transaction without a change output, or
creates one shielded change output worth the excess, or adds the excess to the fee, or refuses the
excess. The request has no change memo.

The list of change modes for an excess (`excessModes`) is a change mode without a change output, and
then one change output in the value pool of the change, when there is such a value pool. Write `T`
for the policy dust threshold and `K` for the cap `maxSurplusToFee`. With a value pool of the
change, the function is this table.

| The excess `e` | Dust action | Change output | Added to the fee |
|---|---|---|---|
| `e = 0` | every one | none | 0 |
| `0 < e` and `T ≤ e` | `reject` | `e` | 0 |
| `0 < e` and `e < T` | `reject` | the wallet refuses the excess | |
| `0 < e` | `allowDustChange` | `e` | 0 |
| `0 < e`, `e < T` and `e ≤ K` | `addDustToFee` | none | `e` |
| `0 < e`, and `T ≤ e` or `K < e` | `addDustToFee` | `e` | 0 |

Without a value pool of the change, the wallet refuses every positive excess, under every dust
action.

The table applies under one assumption. The request has an output that has the rest of the inputs,
and the wallet computes the value of that output again for each change mode, with the mode fee of
the change mode. When the mode fee rises, the value of the output falls by the same amount. So the
surplus is the excess in both change modes, and the change output would hold the excess. The table
is rule V1 under this assumption. The functions of this module compute no value of an output.

The module holds these theorems:

* the rows of the table (`excessUse?_zero`, `excessUse?_none_of_pos`, `excessUse?_reject`,
  `excessUse?_allowDustChange`, `excessUse?_addDustToFee`). The function depends on the excess, the
  value pool of the change, the dust action, `T` and `K` alone (`excessUse?_congr`);
* the change mode is a listed one (`ExcessUse.mode_mem`). The change values and the amount added to
  the fee sum to the excess (`ExcessUse.sum_changeValues_add_addedToFee`). A change value is the
  excess, and is positive (`ExcessUse.eq_and_pos_of_mem_changeValues`). The amount added to the fee
  is 0 or the excess, and at most `K` (`ExcessUse.addedToFee_cases`);
* the wallet refuses a positive excess without a value pool of the change, and under `reject` a
  positive excess below `T`, and no other (`excessUse?_eq_none_iff`);
* let the auxiliary fee be such that the change output of the successor would hold the excess. Then
  rule V1 of a listed change mode has a result exactly when the table has that change mode, and the
  two results agree (`applyRuleV1_eq_some_iff_excessUse?`). So rule V1 has a result in at most one
  listed change mode (`eq_of_applyRuleV1_eq_some`);
* without an auxiliary fee, rule V1 of a listed change mode has a result exactly when the table has
  that change mode with nothing added to the fee (`applyRuleV1_none_eq_some_iff_excessUse?`). This
  is the one difference: the wallet needs no auxiliary fee for the table;
* in the change mode of the table, rule V1 has the result of the table for every auxiliary fee of at
  least the fee, and without one when nothing goes to the fee
  (`applyRuleV1_of_excessUse?_eq_some`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- What the wallet does with an excess that it does not refuse. -/
structure ExcessUse where
  /-- The change mode of the transaction. -/
  mode : ChangeMode
  /-- The value in zatoshis of each change output. -/
  changeValues : List Nat
  /-- The amount in zatoshis that the transaction pays above its mode fee. -/
  addedToFee : Nat
  deriving DecidableEq, Repr

/-- The change modes for an excess, in order. The argument `change?` is the value pool of the
change, or `none` when the transaction can have no change output. The result is a change mode
without a change output, and then one change output in that value pool, if there is one. The change
output is the successor of the change mode without a change output. -/
def excessModes (change? : Option Pool) : List ChangeMode :=
  baseListOf true (change?.map Successor.shielded).toList

/-- What the wallet does with an excess. The argument `settings` is the settings of rule V1,
`change?` is the value pool of the change, or `none` when the transaction can have no change output,
and `e` is the excess in zatoshis. The result is `none` when the wallet refuses the excess:

* for the excess 0, the change mode without a change output;
* for a positive excess without a value pool of the change, `none`;
* for a positive excess of at least `settings.wholeSurplusThreshold`, one change output worth the
  excess. That cutoff is the policy dust threshold under `reject`, 0 under `allowDustChange`, and
  under `addDustToFee` the lesser of the policy dust threshold and `settings.maxSurplusToFee + 1`;
* for a smaller excess, under `addDustToFee` the change mode without a change output with the excess
  added to the fee, and `none` under `reject`.

The result does not depend on `settings.hasMemo`. -/
def excessUse? (settings : ChangeSettings) (change? : Option Pool) (e : Nat) : Option ExcessUse :=
  let withoutChange : ExcessUse :=
    { mode := .noChangeOutput (change?.map .shielded), changeValues := [], addedToFee := e }
  if e = 0 then some withoutChange
  else
    match change? with
    | none => none
    | some x =>
      if settings.wholeSurplusThreshold ≤ e then
        some { mode := .shielded x .one, changeValues := [e], addedToFee := 0 }
      else if settings.dustPolicy.action = .addDustToFee then some withoutChange
      else none

variable {settings settings' : ChangeSettings} {change? : Option Pool} {x : Pool} {e : Nat}
  {u : ExcessUse}

/-! ## The rows of the table -/

/-- The excess 0: no change output, and nothing added to the fee. -/
theorem excessUse?_zero (settings : ChangeSettings) (change? : Option Pool) :
    excessUse? settings change? 0 = some
      { mode := .noChangeOutput (change?.map .shielded), changeValues := [], addedToFee := 0 } :=
  rfl

/-- Without a value pool of the change, the wallet refuses every positive excess. -/
theorem excessUse?_none_of_pos (settings : ChangeSettings) (hpos : 0 < e) :
    excessUse? settings none e = none :=
  ite_eq_right (Nat.ne_of_gt hpos)

/-- A positive excess under `reject`: a change output for an excess of at least the policy dust
threshold, and no result below it. -/
theorem excessUse?_reject (haction : settings.dustPolicy.action = .reject) (x : Pool)
    (hpos : 0 < e) :
    excessUse? settings (some x) e =
      if settings.dustPolicy.dustThreshold ≤ e then
        some { mode := .shielded x .one, changeValues := [e], addedToFee := 0 }
      else none := by
  simp only [excessUse?, ChangeSettings.wholeSurplusThreshold, haction, Nat.ne_of_gt hpos,
    reduceCtorEq, ↓reduceIte]

/-- A positive excess under `allowDustChange`: a change output. -/
theorem excessUse?_allowDustChange (haction : settings.dustPolicy.action = .allowDustChange)
    (x : Pool) (hpos : 0 < e) :
    excessUse? settings (some x) e =
      some { mode := .shielded x .one, changeValues := [e], addedToFee := 0 } := by
  simp only [excessUse?, ChangeSettings.wholeSurplusThreshold, haction, Nat.ne_of_gt hpos,
    Nat.zero_le, ↓reduceIte]

/-- A positive excess under `addDustToFee`: the wallet adds the excess to the fee when it is less
than the policy dust threshold and at most the cap, and creates a change output otherwise. -/
theorem excessUse?_addDustToFee (haction : settings.dustPolicy.action = .addDustToFee) (x : Pool)
    (hpos : 0 < e) :
    excessUse? settings (some x) e =
      if e < settings.dustPolicy.dustThreshold ∧ e ≤ settings.maxSurplusToFee then
        some { mode := .noChangeOutput (some (.shielded x)), changeValues := [], addedToFee := e }
      else some { mode := .shielded x .one, changeValues := [e], addedToFee := 0 } := by
  have hcutoff : (min settings.dustPolicy.dustThreshold (settings.maxSurplusToFee + 1) ≤ e) ↔
      ¬ (e < settings.dustPolicy.dustThreshold ∧ e ≤ settings.maxSurplusToFee) := by omega
  simp only [excessUse?, ChangeSettings.wholeSurplusThreshold, haction, Nat.ne_of_gt hpos, hcutoff,
    Option.map_some, ite_not, ↓reduceIte]

/-- The result depends on three values of the settings alone: the dust action, the policy dust
threshold of a shielded change output, and the cap. -/
theorem excessUse?_congr (haction : settings.dustPolicy.action = settings'.dustPolicy.action)
    (hthreshold : settings.dustPolicy.dustThreshold = settings'.dustPolicy.dustThreshold)
    (hcap : settings.maxSurplusToFee = settings'.maxSurplusToFee) (change? : Option Pool)
    (e : Nat) : excessUse? settings change? e = excessUse? settings' change? e := by
  unfold excessUse? ChangeSettings.wholeSurplusThreshold
  rw [haction, hthreshold, hcap]

/-- The three forms of a result `u`:

* without a change output, for the excess 0, with nothing added to the fee;
* without a change output, for a positive excess under `addDustToFee` that is less than the policy
  dust threshold and at most the cap, with the excess added to the fee;
* one change output worth the excess, for a positive excess of at least
  `settings.wholeSurplusThreshold`, with nothing added to the fee. -/
theorem excessUse?_cases (h : excessUse? settings change? e = some u) :
    (e = 0 ∧ u = { mode := .noChangeOutput (change?.map .shielded), changeValues := []
                   addedToFee := 0 }) ∨
      (∃ x, change? = some x ∧ 0 < e ∧ settings.dustPolicy.action = .addDustToFee ∧
        e < settings.dustPolicy.dustThreshold ∧ e ≤ settings.maxSurplusToFee ∧
        u = { mode := .noChangeOutput (some (.shielded x)), changeValues := [], addedToFee := e }) ∨
      ∃ x, change? = some x ∧ 0 < e ∧ settings.wholeSurplusThreshold ≤ e ∧
        u = { mode := .shielded x .one, changeValues := [e], addedToFee := 0 } := by
  unfold excessUse? at h
  split at h
  next hzero =>
    subst hzero
    exact Or.inl ⟨rfl, (Option.some.inj h).symm⟩
  next hne =>
    have hpos := Nat.pos_of_ne_zero hne
    split at h
    next => nomatch h
    next x =>
      split at h
      next hle => exact Or.inr (Or.inr ⟨x, rfl, hpos, hle, (Option.some.inj h).symm⟩)
      next hlt =>
        obtain ⟨haction, hu⟩ := Option.ite_none_right_eq_some.mp h
        unfold ChangeSettings.wholeSurplusThreshold at hlt
        rw [haction] at hlt
        dsimp only at hlt
        exact Or.inr (Or.inl ⟨x, rfl, hpos, haction, by omega, by omega,
          (Option.some.inj hu).symm⟩)

/-- When the wallet refuses an excess: the excess is positive, and there is no value pool of the
change, or the dust action is `reject` and the excess is less than the policy dust threshold. -/
theorem excessUse?_eq_none_iff : excessUse? settings change? e = none ↔
    0 < e ∧ (change? = none ∨ (settings.dustPolicy.action = .reject ∧
      e < settings.dustPolicy.dustThreshold)) := by
  by_cases hzero : e = 0
  · subst hzero
    exact ⟨fun h => (nomatch h), fun h => absurd h.1 (Nat.lt_irrefl 0)⟩
  · have hpos := Nat.pos_of_ne_zero hzero
    cases change? with
    | none => exact iff_of_true (excessUse?_none_of_pos settings hpos) ⟨hpos, Or.inl rfl⟩
    | some x =>
      cases haction : settings.dustPolicy.action with
      | reject =>
        rw [excessUse?_reject haction x hpos]
        by_cases hle : settings.dustPolicy.dustThreshold ≤ e
        · rw [ite_eq_left hle]
          exact ⟨fun h => (nomatch h), fun h => h.2.elim (fun h => nomatch h) fun h =>
            absurd h.2 (Nat.not_lt_of_le hle)⟩
        · rw [ite_eq_right hle]
          exact iff_of_true rfl ⟨hpos, Or.inr ⟨rfl, Nat.lt_of_not_le hle⟩⟩
      | allowDustChange =>
        rw [excessUse?_allowDustChange haction x hpos]
        exact ⟨fun h => (nomatch h), fun h => h.2.elim (fun h => nomatch h) fun h => nomatch h.1⟩
      | addDustToFee =>
        rw [excessUse?_addDustToFee haction x hpos]
        refine ⟨fun h => ?_, fun h => h.2.elim (fun h => nomatch h) fun h => nomatch h.1⟩
        split at h <;> nomatch h

/-! ## The facts of a result -/

namespace ExcessUse

/-- The change mode of a result is a listed one. -/
theorem mode_mem (h : excessUse? settings change? e = some u) : u.mode ∈ excessModes change? := by
  rcases excessUse?_cases h with ⟨_, rfl⟩ | ⟨x, rfl, _, _, _, _, rfl⟩ | ⟨x, rfl, _, _, rfl⟩
  · cases change? <;> exact List.mem_cons_self
  · exact List.mem_cons_self
  · exact List.mem_cons_of_mem _ (List.mem_singleton_self _)

/-- The change values and the amount added to the fee sum to the excess. -/
theorem sum_changeValues_add_addedToFee (h : excessUse? settings change? e = some u) :
    u.changeValues.sum + u.addedToFee = e := by
  rcases excessUse?_cases h with ⟨rfl, rfl⟩ | ⟨_, _, _, _, _, _, rfl⟩ | ⟨_, _, _, _, rfl⟩
  · rfl
  · exact Nat.zero_add e
  · exact List.sum_singleton

/-- A change value of a result is the excess, and is positive. -/
theorem eq_and_pos_of_mem_changeValues (h : excessUse? settings change? e = some u) :
    ∀ v ∈ u.changeValues, v = e ∧ 0 < v := by
  rcases excessUse?_cases h with ⟨_, rfl⟩ | ⟨_, _, _, _, _, _, rfl⟩ | ⟨_, _, hpos, _, rfl⟩
  · exact fun _ hv => absurd hv List.not_mem_nil
  · exact fun _ hv => absurd hv List.not_mem_nil
  · intro v hv
    rw [List.mem_singleton.mp hv]
    exact ⟨rfl, hpos⟩

/-- The amount added to the fee is 0 or the excess, and is at most the cap. -/
theorem addedToFee_cases (h : excessUse? settings change? e = some u) :
    (u.addedToFee = 0 ∨ u.addedToFee = e) ∧ u.addedToFee ≤ settings.maxSurplusToFee := by
  rcases excessUse?_cases h with ⟨_, rfl⟩ | ⟨_, _, _, _, _, hle, rfl⟩ | ⟨_, _, _, _, rfl⟩
  · exact ⟨Or.inl rfl, Nat.zero_le _⟩
  · exact ⟨Or.inr rfl, hle⟩
  · exact ⟨Or.inl rfl, Nat.zero_le _⟩

end ExcessUse

/-! ## The table and rule V1 -/

/-- Rule V1 of the change output of an excess, against the table. For the change output in `x`,
without a change memo, rule V1 at the surplus `e` returns `res` exactly when the table has that
change output for `e`, and `res` has the change values of the table and the fee `fee`. -/
theorem ruleV1_one_eq_some_iff_excessUse? (hmemo : settings.hasMemo = false) (x : Pool)
    (fee e : Nat) (res : RuleV1Result) :
    ruleV1 settings .one fee e = some res ↔ ∃ u, excessUse? settings (some x) e = some u ∧
      u.mode = .shielded x .one ∧
        res = { changeValues := u.changeValues, feePaid := fee + u.addedToFee } := by
  rw [ruleV1_one_eq_some_iff_of_not_hasMemo hmemo, changeThreshold_one_of_not_hasMemo hmemo,
    Nat.max_le]
  constructor
  · intro ⟨⟨hpos, hle⟩, hres⟩
    exact ⟨_, (ite_eq_right (Nat.ne_of_gt hpos)).trans (ite_eq_left hle), rfl, hres⟩
  · intro ⟨u, hu, hmode, hres⟩
    rcases excessUse?_cases hu with ⟨_, rfl⟩ | ⟨_, _, _, _, _, _, rfl⟩ | ⟨_, _, hpos, hle, rfl⟩
    · nomatch hmode
    · nomatch hmode
    · exact ⟨⟨hpos, hle⟩, hres⟩

/-- The table without a change output. The table has the change mode without a change output for
`e`, with the change values and the fee of `res`, exactly when two conditions hold. The first is
that `e` is 0, or that there is a value pool of the change and `e` satisfies the conditions of the
row under `addDustToFee`. The second is that `res` has no change value and the fee `fee + e`. -/
theorem exists_excessUse?_withoutChange_iff (settings : ChangeSettings) (change? : Option Pool)
    (fee e : Nat) (res : RuleV1Result) :
    (∃ u, excessUse? settings change? e = some u ∧
        u.mode = .noChangeOutput (change?.map .shielded) ∧
          res = { changeValues := u.changeValues, feePaid := fee + u.addedToFee }) ↔
      (e = 0 ∨ ((∃ x, change? = some x) ∧ settings.dustPolicy.action = .addDustToFee ∧
          e < settings.dustPolicy.dustThreshold ∧ e ≤ settings.maxSurplusToFee)) ∧
        res = { changeValues := [], feePaid := fee + e } := by
  constructor
  · intro ⟨u, hu, hmode, hres⟩
    rcases excessUse?_cases hu with
      ⟨rfl, rfl⟩ | ⟨x, hx, _, haction, hlt, hle, rfl⟩ | ⟨_, _, _, _, rfl⟩
    · exact ⟨Or.inl rfl, hres⟩
    · exact ⟨Or.inr ⟨⟨x, hx⟩, haction, hlt, hle⟩, hres⟩
    · nomatch hmode
  · intro ⟨hrow, hres⟩
    by_cases hzero : e = 0
    · subst hzero
      exact ⟨_, excessUse?_zero settings change?, rfl, hres⟩
    · obtain ⟨⟨x, rfl⟩, haction, hbounds⟩ := hrow.resolve_left hzero
      exact ⟨_, (excessUse?_addDustToFee haction x (Nat.pos_of_ne_zero hzero)).trans
        (ite_eq_left hbounds), rfl, hres⟩

/-- The listed change modes for an excess: the change mode without a change output, and the change
output in the value pool of the change. -/
theorem mem_excessModes_iff {m : ChangeMode} :
    m ∈ excessModes change? ↔
      m = .noChangeOutput (change?.map .shielded) ∨
        ∃ x, change? = some x ∧ m = .shielded x .one := by
  cases change? with
  | none =>
    refine List.mem_singleton.trans ⟨Or.inl, fun h => h.elim id fun ⟨_, h, _⟩ => nomatch h⟩
  | some x =>
    refine List.mem_cons.trans (or_congr_right (List.mem_singleton.trans
      ⟨fun h => ⟨x, rfl, h⟩, fun ⟨_, hx, h⟩ => ?_⟩))
    cases hx
    exact h

/-- The table is rule V1 of each listed change mode.

Hypotheses: the caller gave no change memo; `m` is a listed change mode for the excess; and the
auxiliary fee `aux` satisfies `fee + e = aux.val + e`.

In rule V1 without a change output, the value that the change output of the successor would hold is
`fee + e - aux.val`. That is the value when `aux` is the mode fee of the successor, and the output
of the request has the same value in both change modes. For a request with an excess, the wallet
computes the value of that output again for each change mode. When the mode fee rises, the value of
the output falls by the same amount, and the change output of the successor would hold `e`. The last
hypothesis is that rule V1 is applied to this value. It holds exactly when `aux` is `fee`, and `aux`
need not be the mode fee of the successor. The theorem does not say that the mode fees of the two
change modes are equal.

Conclusion: rule V1 of `m` at the surplus `e` returns `res` exactly when the table has the change
mode `m` for `e`, and `res` has the change values of the table, and the fee `fee` plus the amount
that the table has above it. -/
theorem applyRuleV1_eq_some_iff_excessUse? (hmemo : settings.hasMemo = false) {m : ChangeMode}
    (hm : m ∈ excessModes change?) {aux : Zatoshis} {fee : Nat} (haux : fee + e = aux.val + e)
    (res : RuleV1Result) :
    m.applyRuleV1 settings (some aux) fee e = some res ↔
      ∃ u, excessUse? settings change? e = some u ∧ u.mode = m ∧
        res = { changeValues := u.changeValues, feePaid := fee + u.addedToFee } := by
  rcases mem_excessModes_iff.mp hm with rfl | ⟨x, rfl, rfl⟩
  · rw [exists_excessUse?_withoutChange_iff]
    refine (noChangeRuleV1_eq_some_iff ..).trans (and_congr_left' ?_)
    rw [surplusToFee_iff]
    constructor
    · rintro (hzero | ⟨s, aux', hs, haux', hle, hcase⟩)
      · exact Or.inl hzero
      · obtain ⟨x, hx, rfl⟩ := Option.map_eq_some_iff.mp hs
        cases haux'
        rcases hcase with hexact | ⟨haction, hlt⟩
        · exact Or.inl (by omega)
        · change fee + e < aux.val + settings.dustPolicy.dustThreshold at hlt
          exact Or.inr ⟨⟨x, hx⟩, haction, by omega, hle⟩
    · rintro (hzero | ⟨⟨x, rfl⟩, haction, hlt, hle⟩)
      · exact Or.inl hzero
      · refine Or.inr ⟨.shielded x, aux, rfl, rfl, hle, Or.inr ⟨haction, ?_⟩⟩
        show fee + e < aux.val + settings.dustPolicy.dustThreshold
        omega
  · exact ruleV1_one_eq_some_iff_excessUse? hmemo x fee e res

/-- Rule V1 has a result for an excess in at most one listed change mode, under the hypotheses of
`applyRuleV1_eq_some_iff_excessUse?`: without a change memo, and with an auxiliary fee for which the
change output of the successor would hold the excess. -/
theorem eq_of_applyRuleV1_eq_some (hmemo : settings.hasMemo = false) {m m' : ChangeMode}
    (hm : m ∈ excessModes change?) (hm' : m' ∈ excessModes change?) {aux : Zatoshis} {fee : Nat}
    (haux : fee + e = aux.val + e) {res res' : RuleV1Result}
    (h : m.applyRuleV1 settings (some aux) fee e = some res)
    (h' : m'.applyRuleV1 settings (some aux) fee e = some res') : m = m' ∧ res = res' := by
  obtain ⟨u, hu, hmode, hres⟩ := (applyRuleV1_eq_some_iff_excessUse? hmemo hm haux res).mp h
  obtain ⟨u', hu', hmode', hres'⟩ := (applyRuleV1_eq_some_iff_excessUse? hmemo hm' haux res').mp h'
  cases hu.symm.trans hu'
  exact ⟨hmode.symm.trans hmode', hres.trans hres'.symm⟩

/-- The difference without an auxiliary fee.

Hypotheses: the caller gave no change memo; and `m` is a listed change mode for the excess.

Conclusion: without an auxiliary fee, rule V1 of `m` at the surplus `e` returns `res` exactly when
the table has the change mode `m` for `e` with nothing added to the fee, and `res` has the change
values of the table and the fee `fee`. So for the row in which the wallet adds a positive excess to
the fee, rule V1 returns no result. The transaction of that row pays its own mode fee and the
excess, and no other fee. -/
theorem applyRuleV1_none_eq_some_iff_excessUse? (hmemo : settings.hasMemo = false) {m : ChangeMode}
    (hm : m ∈ excessModes change?) (fee : Nat) (res : RuleV1Result) :
    m.applyRuleV1 settings none fee e = some res ↔
      ∃ u, excessUse? settings change? e = some u ∧ u.mode = m ∧ u.addedToFee = 0 ∧
        res = { changeValues := u.changeValues, feePaid := fee } := by
  rcases mem_excessModes_iff.mp hm with rfl | ⟨x, rfl, rfl⟩
  · refine (noChangeRuleV1_eq_some_iff ..).trans ?_
    rw [surplusToFee_iff]
    constructor
    · rintro ⟨rfl | ⟨_, _, _, h, _⟩, hres⟩
      · exact ⟨_, excessUse?_zero settings change?, rfl, rfl, hres⟩
      · nomatch h
    · intro ⟨u, hu, hmode, hadded, hres⟩
      rcases excessUse?_cases hu with
        ⟨rfl, rfl⟩ | ⟨_, _, hpos, _, _, _, rfl⟩ | ⟨_, _, _, _, rfl⟩
      · exact ⟨Or.inl rfl, hres⟩
      · exact absurd hadded (Nat.ne_of_gt hpos)
      · nomatch hmode
  · refine (ruleV1_one_eq_some_iff_excessUse? hmemo x fee e res).trans (exists_congr fun u => ?_)
    refine and_congr_right fun hu => and_congr_right fun hmode => ?_
    have hadded : u.addedToFee = 0 := by
      rcases excessUse?_cases hu with
        ⟨_, rfl⟩ | ⟨_, _, _, _, _, _, rfl⟩ | ⟨_, _, _, _, rfl⟩
      · rfl
      · nomatch hmode
      · rfl
    rw [hadded]
    exact (and_iff_right rfl).symm

/-- Rule V1 has the result of the table in the change mode of the table, for an auxiliary fee of at
least the fee.

Hypotheses: there is no change memo; the table has the use `u` for the excess `e`; and when `u` adds
a positive amount to the fee, there is an auxiliary fee, and it is at least `fee`. With nothing
added to the fee, there need be no auxiliary fee.

Conclusion: rule V1 in the change mode of `u`, at the fee `fee` and the surplus `e`, returns the
change values of `u`, and the fee `fee` plus the amount that `u` adds. The theorem says nothing of
the other listed change modes, in which rule V1 can have a result too. -/
theorem applyRuleV1_of_excessUse?_eq_some (hmemo : settings.hasMemo = false)
    (h : excessUse? settings change? e = some u) {aux? : Option Zatoshis} {fee : Nat}
    (haux : 0 < u.addedToFee → ∃ aux, aux? = some aux ∧ fee ≤ aux.val) :
    u.mode.applyRuleV1 settings aux? fee e =
      some { changeValues := u.changeValues, feePaid := fee + u.addedToFee } := by
  rcases excessUse?_cases h with
    ⟨rfl, rfl⟩ | ⟨x, rfl, hpos, haction, hlt, hle, rfl⟩ | ⟨x, rfl, hpos, hle, rfl⟩
  · exact (noChangeRuleV1_eq_some_iff ..).mpr ⟨Or.inl rfl, rfl⟩
  · obtain ⟨aux, rfl, hfee⟩ := haux hpos
    refine (noChangeRuleV1_eq_some_iff ..).mpr ⟨Or.inr ((surplusToFee_iff ..).mpr
      ⟨_, aux, rfl, rfl, hle, Or.inr ⟨haction, ?_⟩⟩), rfl⟩
    show fee + e < aux.val + settings.dustPolicy.dustThreshold
    omega
  · exact ((ruleV1_one_eq_some_iff_excessUse? hmemo x fee e _).mpr ⟨_, h, rfl, rfl⟩)

end InputSelection
