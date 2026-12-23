import InputSelection.ChangeThreshold

/-!
# Candidates, change modes, and the context of rules V0 to V3

This module defines candidates (`Candidate`), the comparison of two candidates with the
same spend counts (`Candidate.TotalsLe`), a candidate with one more note
(`Candidate.AddsNote`), change targets (`ChangeTarget`), change modes (`ChangeMode`), and
the fixed values that the wallet uses when it applies rules V0, V1, V2 and V3 to a
candidate in a change mode (`RuleContext`). The module also defines the facts about these
values that the wallet guarantees before it applies the rules (`RuleContext.Guarantees`), which
do not depend on the dust action (`RuleContext.Guarantees.withDustAction`).
For a change mode, the module also holds the sums, the ranges and the number of the values
of a result of rule V1, the conditions under which the fee of a result exceeds the fee argument
(`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`, `ChangeMode.applyRuleV1_feePaid_sub_fee_le`), the
fee of such a result (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`), and
the change threshold as an amount of type `Zatoshis`.

A candidate is a set of notes that the wallet evaluates during input selection. The model
represents a candidate by its spend counts and its input totals, with one value for each input
class. A value pool is a source value pool of a candidate when the spend count of the candidate
in the notes of that value pool is positive.
-/

namespace InputSelection

/-! ## Candidates -/

/-- A candidate: a set of notes that the wallet evaluates during input selection. The
model represents the set of notes by its spend counts and its input totals. -/
structure Candidate where
  /-- For each input class, the number of inputs of the candidate in that input class: for the
  notes of a value pool, the number of notes of the candidate in that value pool. -/
  counts : SpendCounts
  /-- For each input class, the total value in zatoshis of the inputs of the candidate in that
  input class: for the notes of a value pool, the total value of the notes of the candidate in
  that value pool. -/
  totals : InputTotals

namespace Candidate

/-- The source value pools of a candidate. The argument `c` is the candidate. A value pool
`x` is in the result when `0 < c.counts (.notes x)`: the candidate holds at least one note of
the value pool `x`. -/
def sources (c : Candidate) : PoolSet :=
  fun x => decide (0 < c.counts (.notes x))

/-- The value pool `x` is a source value pool of `c` exactly when `0 < c.counts (.notes x)`. -/
@[simp]
theorem sources_eq_true_iff (c : Candidate) (x : Pool) :
    c.sources x = true ↔ 0 < c.counts (.notes x) := by
  simp [sources]

/-- The spend counts and the input totals of a candidate agree. The argument `c` is the
candidate. The proposition is that, for every input class `k`, `c.counts k = 0` holds
exactly when `c.totals k = 0` holds. The spend counts and the input totals of a set of
notes agree when every note of the set is worth more than 0. -/
def CountsAgree (c : Candidate) : Prop :=
  ∀ k, c.counts k = 0 ↔ c.totals k = 0

/-- The agreement of the spend counts and the input totals is decidable. -/
instance (c : Candidate) : Decidable c.CountsAgree :=
  inferInstanceAs (Decidable (∀ k, c.counts k = 0 ↔ c.totals k = 0))

/-- If the spend counts and the input totals of `c` agree, then `0 < c.totals k` holds
exactly when `0 < c.counts k` holds. -/
theorem CountsAgree.totals_pos_iff {c : Candidate} (h : c.CountsAgree) (k : InputClass) :
    0 < c.totals k ↔ 0 < c.counts k := by
  have hk := h k
  omega

/-- Two candidates with the same spend counts have the same source value pools: if
`c.counts = c'.counts`, then `c.sources = c'.sources`. -/
theorem sources_eq_of_counts_eq {c c' : Candidate} (h : c.counts = c'.counts) :
    c.sources = c'.sources := by
  unfold sources
  rw [h]

/-- With one more spend in an input class with a positive spend count, the source value pools
stay the same. Let `0 < c.counts k`, and let `c'.counts = c.counts.addOne k`. Then
`c'.sources = c.sources`. -/
theorem sources_eq_of_counts_eq_addOne {c c' : Candidate} {k : InputClass}
    (hpos : 0 < c.counts k) (hcounts : c'.counts = c.counts.addOne k) :
    c'.sources = c.sources := by
  funext y
  rw [Bool.eq_iff_iff, sources_eq_true_iff, sources_eq_true_iff, hcounts]
  by_cases hy : InputClass.notes y = k
  · rw [hy, SpendCounts.addOne_self]
    exact ⟨fun _ => hpos, fun _ => Nat.succ_pos _⟩
  · rw [SpendCounts.addOne_of_ne hy]

/-- The comparison of two candidates with the same spend counts. The arguments `c` and `c'`
are the candidates. The proposition holds when two conditions hold: `c` and `c'` have the
same spend counts, and each input total of `c'` is at least the input total of `c` in the
same input class. -/
structure TotalsLe (c c' : Candidate) : Prop where
  /-- The two candidates have the same spend counts. -/
  counts_eq : c.counts = c'.counts
  /-- Each input total of `c'` is at least the input total of `c` in the same input class. -/
  totals_le : ∀ k, c.totals k ≤ c'.totals k

/-- Every candidate `c` satisfies `c.TotalsLe c`. -/
theorem TotalsLe.refl (c : Candidate) : c.TotalsLe c :=
  ⟨rfl, fun _ => Nat.le_refl _⟩

/-- If `c.TotalsLe c'` and `c'.TotalsLe c''`, then `c.TotalsLe c''`. -/
theorem TotalsLe.trans {c c' c'' : Candidate} (h : c.TotalsLe c') (h' : c'.TotalsLe c'') :
    c.TotalsLe c'' :=
  ⟨h.counts_eq.trans h'.counts_eq, fun k => Nat.le_trans (h.totals_le k) (h'.totals_le k)⟩

/-- If `c.TotalsLe c'`, then `c` and `c'` have the same source value pools. -/
theorem TotalsLe.sources_eq {c c' : Candidate} (h : c.TotalsLe c') : c.sources = c'.sources :=
  sources_eq_of_counts_eq h.counts_eq

/-- One more input. The arguments `c` and `c'` are the candidates, `k` is an input class, and
`v` is a value in zatoshis. The proposition holds when `c'` is `c` with one more input worth
`v` in `k`, which means three conditions. The spend counts of `c'` are those of `c` with
one more spend in `k`: `c.counts.addOne k`. The input total of `c'` in `k` is the input
total of `c` in `k` plus `v`. In every other input class, the input total of `c'` is the
input total of `c`. For the notes of a value pool, the input is a note of that value pool. -/
structure AddsNote (c c' : Candidate) (k : InputClass) (v : Nat) : Prop where
  /-- The spend counts of `c'` are those of `c` with one more spend in `k`. -/
  counts_eq : c'.counts = c.counts.addOne k
  /-- The input total of `c'` in `k` is the input total of `c` in `k` plus `v`. -/
  total_self : c'.totals k = c.totals k + v
  /-- In every input class other than `k`, the input total of `c'` is that of `c`. -/
  total_of_ne : ∀ j, j ≠ k → c'.totals j = c.totals j

/-- If `c.AddsNote c' k v`, then each input total of `c'` is at least the input total of
`c` in the same input class. -/
theorem AddsNote.totals_le {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) : ∀ j, c.totals j ≤ c'.totals j := by
  intro j
  by_cases hj : j = k
  · rw [hj, h.total_self]
    exact Nat.le_add_right _ _
  · rw [h.total_of_ne j hj]
    exact Nat.le_refl _

/-- If `c.AddsNote c' k v`, then the sum of the input totals of `c'` is the sum of the
input totals of `c` plus `v`. -/
theorem AddsNote.sumClasses_totals {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) : sumClasses c'.totals = sumClasses c.totals + v :=
  sumClasses_eq_add_of_eq_add h.total_self h.total_of_ne

/-- The change with one more input and the same fee. Let `c'` be `c` with one more input worth
`d` in the input class `k`. Let the input totals of `c` sum to `po.total + fee + change`, and
those of `c'` to `po.total + fee + change'`. Then `change' = change + d`. -/
theorem change_eq_of_addsNote {po : Payouts} {c c' : Candidate} {k : InputClass}
    {d fee change change' : Nat} (hadd : c.AddsNote c' k d)
    (hbal : sumClasses c.totals = po.total + fee + change)
    (hbal' : sumClasses c'.totals = po.total + fee + change') : change' = change + d := by
  have hsum := hadd.sumClasses_totals
  omega

/-- If `c.AddsNote c' k v` and `0 < c.counts k`, then `c'` and `c` have the same source value
pools. -/
theorem AddsNote.sources_eq {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hpos : 0 < c.counts k) : c'.sources = c.sources :=
  sources_eq_of_counts_eq_addOne hpos h.counts_eq

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let the input total of `c'` in `k` be positive. Then the spend counts and the input
totals of `c'` agree. -/
theorem AddsNote.countsAgree_of_totals_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hpos : 0 < c'.totals k) :
    c'.CountsAgree := by
  intro j
  rw [h.counts_eq]
  by_cases hj : j = k
  · rw [hj, SpendCounts.addOne_self]
    constructor
    · intro hzero
      omega
    · intro hzero
      omega
  · rw [SpendCounts.addOne_of_ne hj, h.total_of_ne j hj]
    exact hagree j

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let `0 < c.counts k`. Then the spend counts and the input totals of `c'` agree, for every
value `v`. -/
theorem AddsNote.countsAgree_of_counts_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hpos : 0 < c.counts k) :
    c'.CountsAgree := by
  have htpos := (hagree.totals_pos_iff k).mpr hpos
  apply h.countsAgree_of_totals_pos hagree
  rw [h.total_self]
  omega

/-- Let `c.AddsNote c' k v` hold, let the spend counts and the input totals of `c` agree,
and let the input be worth more than 0 (`0 < v`). Then the spend counts and the input
totals of `c'` agree. -/
theorem AddsNote.countsAgree_of_value_pos {c c' : Candidate} {k : InputClass} {v : Nat}
    (h : c.AddsNote c' k v) (hagree : c.CountsAgree) (hv : 0 < v) : c'.CountsAgree := by
  apply h.countsAgree_of_totals_pos hagree
  rw [h.total_self]
  omega

end Candidate

/-! ## Change modes -/

/-- The change target of a change mode: the kind of change, and for shielded change the
value pool of the change outputs. The wallet compares change targets under rule V3.

A change target is not a change destination (`ChangeDestination`). Rule V2 uses the change
destination, which describes only the shielded change outputs. Transparent change and no
change output have the same change destination `none`. The change target is the value
that the wallet compares under rule V3, so these two kinds of change can have different
change targets. In this model every change target is shielded change in one value
pool. -/
inductive ChangeTarget where
  /-- Shielded change outputs in the value pool `pool`. -/
  | shielded (pool : Pool)
  deriving DecidableEq, Repr

/-- The value pool of the shielded change of a change target. The argument `target` is
the change target. For shielded change in the value pool `x`, the result is `some x`. -/
def ChangeTarget.pool? (target : ChangeTarget) : Option Pool :=
  match target with
  | shielded x => some x

/-- A change mode: where the change of a transaction goes, and in how many change
outputs. In this model, every change mode has shielded change outputs in one value
pool. -/
inductive ChangeMode where
  /-- Shielded change: the change outputs `outputs` in the value pool `pool`. -/
  | shielded (pool : Pool) (outputs : ChangeOutputs)
  deriving DecidableEq, Repr

namespace ChangeMode

/-- The change target of a change mode. The argument `m` is the change mode. For the
change outputs `outputs` in the value pool `x`, the result is `ChangeTarget.shielded x`.
The number of change outputs and their least values are not part of the change
target. -/
def target (m : ChangeMode) : ChangeTarget :=
  match m with
  | shielded x _ => .shielded x

/-- The change destination of a change mode. The argument `m` is the change mode. For the
change outputs `outputs` in the value pool `x`, the result is
`some (outputs.toShieldedChange x)`. -/
def destination (m : ChangeMode) : ChangeDestination :=
  match m with
  | shielded x outputs => some (outputs.toShieldedChange x)

/-- The change target of the change outputs `outputs` in the value pool `x` is
`ChangeTarget.shielded x`. -/
@[simp]
theorem target_shielded (x : Pool) (outputs : ChangeOutputs) :
    (shielded x outputs).target = .shielded x :=
  rfl

/-- The change destination of the change outputs `outputs` in the value pool `x` is
`some (outputs.toShieldedChange x)`. -/
@[simp]
theorem destination_shielded (x : Pool) (outputs : ChangeOutputs) :
    (shielded x outputs).destination = some (outputs.toShieldedChange x) :=
  rfl

/-- The value pool of the change of a change mode is the value pool of its change target:
`changePool m.destination = m.target.pool?`. -/
theorem changePool_destination (m : ChangeMode) : changePool m.destination = m.target.pool? :=
  match m with
  | shielded _ _ => rfl

/-- Two change modes with the same change target have their change in the same value
pool. -/
theorem changePool_destination_eq_of_target_eq {m m' : ChangeMode}
    (h : m'.target = m.target) : changePool m'.destination = changePool m.destination := by
  rw [changePool_destination, changePool_destination, h]

/-- The change of the change mode `shielded x outputs` goes to the value pool `x`. -/
theorem changePool_destination_shielded (x : Pool) (outputs : ChangeOutputs) :
    changePool (shielded x outputs).destination = some x :=
  rfl

/-- A change mode with one change output. The argument `m` is the change mode. For the
change outputs `outputs` in a value pool, the proposition is `outputs = .one`. -/
def IsOneOutput (m : ChangeMode) : Prop :=
  match m with
  | shielded _ outputs => outputs = .one

/-- `IsOneOutput` is decidable. The instance is defined by cases on the change mode, so
`decide` can evaluate it. -/
instance instDecidableIsOneOutput : (m : ChangeMode) → Decidable m.IsOneOutput
  | shielded _ outputs => inferInstanceAs (Decidable (outputs = .one))

/-- Two change modes with the same change target and one change output each are equal: if
`m'.target = m.target`, `m.IsOneOutput` and `m'.IsOneOutput`, then `m' = m`. -/
theorem eq_of_target_eq_of_isOneOutput {m m' : ChangeMode} (htarget : m'.target = m.target)
    (hm : m.IsOneOutput) (hm' : m'.IsOneOutput) : m' = m := by
  cases m with
  | shielded x outputs =>
    cases m' with
    | shielded y outputs' =>
      have hxy : y = x := ChangeTarget.shielded.inj htarget
      have ho : outputs = .one := hm
      have ho' : outputs' = .one := hm'
      rw [hxy, ho, ho']

/-- Rule V1 for a change mode. The argument `policy` is the dust output policy, `m` is
the change mode, and `surplus` is the surplus. For the change outputs `outputs` in a value
pool, the proposition is `RuleV1Admits policy outputs surplus`. -/
def RuleV1Admits (policy : DustOutputPolicy) (m : ChangeMode) (surplus : Nat) : Prop :=
  match m with
  | shielded _ outputs => InputSelection.RuleV1Admits policy outputs surplus

/-- Rule V1 for a change mode is decidable. The instance is defined by cases on the change
mode, so `decide` can evaluate it. -/
instance instDecidableRuleV1Admits :
    (policy : DustOutputPolicy) → (m : ChangeMode) → (surplus : Nat) →
      Decidable (RuleV1Admits policy m surplus)
  | policy, shielded _ outputs, surplus =>
    InputSelection.instDecidableRuleV1Admits policy outputs surplus

/-- The result of rule V1 for a change mode. The argument `settings` is the settings of
rule V1, `m` is the change mode, `fee` is the fee under the fee rule, and `surplus` is the
surplus. For the change outputs `outputs` in a value pool, the result is
`ruleV1 settings outputs fee surplus`. -/
def applyRuleV1 (settings : ChangeSettings) (m : ChangeMode) (fee surplus : Nat) :
    Option RuleV1Result :=
  match m with
  | shielded _ outputs => ruleV1 settings outputs fee surplus

/-- `m.applyRuleV1 settings fee surplus` returns a result exactly when
`m.RuleV1Admits settings.dustPolicy surplus` holds. -/
theorem applyRuleV1_isSome_iff (settings : ChangeSettings) (m : ChangeMode)
    (fee surplus : Nat) :
    (m.applyRuleV1 settings fee surplus).isSome ↔ m.RuleV1Admits settings.dustPolicy surplus :=
  match m with
  | shielded _ outputs => ruleV1_isSome_iff settings outputs fee surplus

/-- The values of a result of `m.applyRuleV1 settings fee surplus` plus the fee that the
transaction pays equal `fee + surplus`. -/
theorem applyRuleV1_sum_add_feePaid {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.sum + res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_add_feePaid hres

/-- The values of a result of `m.applyRuleV1 settings fee surplus` sum to at most
`surplus`. -/
theorem applyRuleV1_sum_changeValues_le {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.sum ≤ surplus := by
  cases m with
  | shielded _ outputs => exact ruleV1_sum_changeValues_le hres

/-- A result of `m.applyRuleV1 settings fee surplus` has one value for each shielded change
output of `m`: the number of its values is `changeCount m.destination`. -/
theorem applyRuleV1_length_changeValues {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.changeValues.length = changeCount m.destination := by
  cases m with
  | shielded x outputs => exact ruleV1_length_changeValues_eq_outputCount hres x

/-- Range lemma for the fee that the transaction pays. If `fee + surplus ≤ MAX_MONEY`, then
the fee that a result of `m.applyRuleV1 settings fee surplus` holds is at most
`MAX_MONEY`. -/
theorem applyRuleV1_feePaid_le_maxMoney {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result} (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings fee surplus = some res) : res.feePaid ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_le_maxMoney hmax hres

/-- Range lemma for the values of the change outputs. If `fee + surplus ≤ MAX_MONEY`, then
each value of a result of `m.applyRuleV1 settings fee surplus` is at most `MAX_MONEY`. -/
theorem applyRuleV1_le_maxMoney_of_mem_changeValues {settings : ChangeSettings}
    {m : ChangeMode} {fee surplus : Nat} {res : RuleV1Result}
    (hmax : fee + surplus ≤ MAX_MONEY)
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    ∀ v ∈ res.changeValues, v ≤ MAX_MONEY := by
  cases m with
  | shielded _ outputs => exact ruleV1_le_maxMoney_of_mem_changeValues hmax hres

/-- The transaction pays more than `fee` exactly when `m` has one change output, the dust action
is `addDustToFee`, `0 < surplus`, `surplus < settings.dustPolicy.dustThreshold` and
`surplus ≤ settings.maxSurplusToFee`, for a result of `m.applyRuleV1 settings fee surplus`. -/
theorem applyRuleV1_fee_lt_feePaid_iff {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    fee < res.feePaid ↔
      (m.IsOneOutput ∧ settings.dustPolicy.action = .addDustToFee ∧ 0 < surplus ∧
        surplus < settings.dustPolicy.dustThreshold ∧ surplus ≤ settings.maxSurplusToFee) := by
  cases m with
  | shielded _ outputs => exact ruleV1_fee_lt_feePaid_iff hres

/-- When the transaction pays more than `fee`, it pays `fee + surplus`, for a result of
`m.applyRuleV1 settings fee surplus`: the change output is worth 0. -/
theorem applyRuleV1_feePaid_eq_of_fee_lt {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) (hlt : fee < res.feePaid) :
    res.feePaid = fee + surplus := by
  cases m with
  | shielded _ outputs =>
    rcases ruleV1_cases hres with ⟨_, hr⟩ | ⟨_, _, _, _, hr⟩ | ⟨_, _, _, hr⟩
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)
    · subst hr
      rfl
    · subst hr
      exact absurd hlt (Nat.lt_irrefl fee)

/-- The excess of the fee that a result of `m.applyRuleV1 settings fee surplus` holds over `fee` is
at most `settings.maxSurplusToFee`. -/
theorem applyRuleV1_feePaid_sub_fee_le {settings : ChangeSettings} {m : ChangeMode}
    {fee surplus : Nat} {res : RuleV1Result}
    (hres : m.applyRuleV1 settings fee surplus = some res) :
    res.feePaid - fee ≤ settings.maxSurplusToFee := by
  cases m with
  | shielded _ outputs => exact ruleV1_feePaid_sub_fee_le hres

/-- The change threshold of a change mode. The argument `policy` is the dust output policy,
and `m` is the change mode. For the change outputs `outputs` in a value pool, the result
is `changeThreshold policy outputs`. -/
def changeThreshold (policy : DustOutputPolicy) (m : ChangeMode) : Nat :=
  match m with
  | shielded _ outputs => InputSelection.changeThreshold policy outputs

/-- The change threshold of a change mode as an amount of type `Zatoshis`. The argument
`policy` is the dust output policy, and `m` is the change mode. The result is
`Zatoshis.ofNat? (m.changeThreshold policy)`. The value `none` means that the change
threshold exceeds `MAX_MONEY`, so the change threshold has no value of type
`Zatoshis`. -/
def changeThreshold? (policy : DustOutputPolicy) (m : ChangeMode) : Option Zatoshis :=
  Zatoshis.ofNat? (m.changeThreshold policy)

/-- Rule V1 holds for a change mode exactly when the surplus is at least the change
threshold, or the surplus is 0 and the change mode has one change output. -/
theorem ruleV1Admits_iff_changeThreshold (policy : DustOutputPolicy) (m : ChangeMode)
    (surplus : Nat) :
    m.RuleV1Admits policy surplus ↔
      (m.changeThreshold policy ≤ surplus ∨ (surplus = 0 ∧ m.IsOneOutput)) :=
  match m with
  | shielded _ outputs => InputSelection.ruleV1Admits_iff_changeThreshold policy outputs surplus

/-- One change output under a dust action other than `reject` has the change threshold
0. -/
theorem changeThreshold_one_of_ne_reject {policy : DustOutputPolicy}
    (haction : policy.action ≠ .reject) (x : Pool) :
    (shielded x .one).changeThreshold policy = 0 := by
  cases ha : policy.action with
  | reject => exact absurd ha haction
  | allowDustChange =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha]
  | addDustToFee =>
    simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, ha]

/-- One change output under `reject` has the policy dust threshold as its change
threshold. -/
theorem changeThreshold_one_of_reject {policy : DustOutputPolicy}
    (haction : policy.action = .reject) (x : Pool) :
    (shielded x .one).changeThreshold policy = policy.dustThreshold := by
  simp only [ChangeMode.changeThreshold, InputSelection.changeThreshold, haction]

end ChangeMode

/-! ## The context of the rules -/

/-- The values that the wallet uses when it applies rules V0, V1, V2 and V3 to a
candidate in a change mode. A context holds these values for one evaluation of a
candidate. -/
structure RuleContext where
  /-- For each value pool, the closure state at the target height. The wallet uses the
  stricter of two states: the state that its caller supplies, and the state under the
  consensus rules. -/
  closures : PoolClosures
  /-- The payouts of the request, with the ZIP 233 amount. -/
  payouts : Payouts
  /-- The settings of rule V1. -/
  settings : ChangeSettings
  /-- The usable value pools. A value pool is usable when four conditions hold: its
  closure state is not "not active", a transaction of the version that the wallet
  creates can have a bundle of the value pool, the wallet can compute an anchor of the
  value pool at the anchor height, and the wallet can build a bundle of the value pool in the
  form that applies under its closure state. -/
  usable : PoolSet
  /-- The value pools in which the account can receive change: the usable value pools
  for which the account has a receiver, and that are not in the second stage of
  closure. -/
  canReceiveChange : PoolSet
  /-- The mode fee: for a change mode and spend counts, the fee in zatoshis under the fee
  rule of the wallet for the layout of a transaction with that change mode and those
  spend counts. The mode fee is the fee that rule V1 takes as its argument `fee`, and the
  fee of the balance equation. -/
  modeFee : ChangeMode → SpendCounts → Nat
  /-- For a set of source value pools, the change modes that the change strategy of the
  wallet lists, most preferred first. The change strategy has other inputs besides the
  set of source value pools. This field holds the list that the change strategy returns
  for one fixed choice of those other inputs, and every use of one context refers to that
  one list. Rule V3 uses only the change targets of the listed change modes. -/
  changeModes : PoolSet → List ChangeMode

namespace RuleContext

/-- The context `ctx` with the dust action `action`. Every other value of the result is
the value of `ctx`. -/
def withDustAction (ctx : RuleContext) (action : DustAction) : RuleContext :=
  { ctx with settings := ctx.settings.withDustAction action }

/-- The closure states of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_closures (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).closures = ctx.closures :=
  rfl

/-- The payouts of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_payouts (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).payouts = ctx.payouts :=
  rfl

/-- The usable value pools of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_usable (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).usable = ctx.usable :=
  rfl

/-- The value pools in which the account can receive change are the same under
`ctx.withDustAction action` as under `ctx`. -/
@[simp]
theorem withDustAction_canReceiveChange (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).canReceiveChange = ctx.canReceiveChange :=
  rfl

/-- The mode fee of `ctx.withDustAction action` is that of `ctx`. -/
@[simp]
theorem withDustAction_modeFee (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).modeFee = ctx.modeFee :=
  rfl

/-- The listed change modes of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_changeModes (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).changeModes = ctx.changeModes :=
  rfl

/-- The dust action of `ctx.withDustAction action` is `action`. -/
@[simp]
theorem withDustAction_action (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).settings.dustPolicy.action = action :=
  rfl

/-! ## What the wallet guarantees about the context -/

/-- No usable value pool of `ctx` is in the state "not active": for every value pool
`x`, if `ctx.usable x = true`, then `ctx.closures x ≠ .notActive`. -/
def UsableActive (ctx : RuleContext) : Prop :=
  ∀ x, ctx.usable x = true → ctx.closures x ≠ .notActive

/-- Every value pool of `ctx` that holds a payment is usable: for every value pool `x`,
if `0 < ctx.payouts.paymentCount x`, then `ctx.usable x = true`. A payment of the value
zero counts as a payment. -/
def PaymentsUsable (ctx : RuleContext) : Prop :=
  ∀ x, 0 < ctx.payouts.paymentCount x → ctx.usable x = true

/-- No value pool of `ctx` in the second stage of closure holds a payment, also none of
the value zero: for every value pool `x`, if `ctx.closures x = .secondStage`, then
`ctx.payouts.paymentCount x = 0`. -/
def NoSecondStagePayment (ctx : RuleContext) : Prop :=
  ∀ x, ctx.closures x = .secondStage → ctx.payouts.paymentCount x = 0

/-- The account can receive change only in a usable value pool that is not in the second
stage of closure: for every value pool `x`, if `ctx.canReceiveChange x = true`, then
`ctx.usable x = true` and `ctx.closures x ≠ .secondStage`. -/
def ReceiveChangeUsable (ctx : RuleContext) : Prop :=
  ∀ x, ctx.canReceiveChange x = true → ctx.usable x = true ∧ ctx.closures x ≠ .secondStage

/-- Every change mode that the change strategy lists has its change in a value pool in
which the account can receive change. For every set of source value pools `sources`,
every change mode `m` in `ctx.changeModes sources`, and every value pool `x`, if the
change of `m` goes to `x`, then `ctx.canReceiveChange x = true`. -/
def ListedCanReceiveChange (ctx : RuleContext) : Prop :=
  ∀ sources, ∀ m ∈ ctx.changeModes sources, ∀ x,
    changePool m.destination = some x → ctx.canReceiveChange x = true

/-- A change mode that the change strategy lists has its change in a value pool in the
first stage of closure only if that value pool is a source value pool. For every set of
source value pools `sources`, every change mode `m` in `ctx.changeModes sources`, and
every value pool `x` in the first stage of closure, if the change of `m` goes to `x`,
then `sources x = true`. -/
def ListedFirstStageSource (ctx : RuleContext) : Prop :=
  ∀ sources, ∀ m ∈ ctx.changeModes sources, ∀ x,
    changePool m.destination = some x → ctx.closures x = .firstStage → sources x = true

/-- `UsableActive` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.UsableActive :=
  inferInstanceAs (Decidable (∀ x, ctx.usable x = true → ctx.closures x ≠ .notActive))

/-- `PaymentsUsable` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.PaymentsUsable :=
  inferInstanceAs (Decidable (∀ x, 0 < ctx.payouts.paymentCount x → ctx.usable x = true))

/-- `NoSecondStagePayment` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.NoSecondStagePayment :=
  inferInstanceAs
    (Decidable (∀ x, ctx.closures x = .secondStage → ctx.payouts.paymentCount x = 0))

/-- `ReceiveChangeUsable` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ReceiveChangeUsable :=
  inferInstanceAs (Decidable (∀ x, ctx.canReceiveChange x = true →
    ctx.usable x = true ∧ ctx.closures x ≠ .secondStage))

/-- `ListedCanReceiveChange` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ListedCanReceiveChange :=
  inferInstanceAs (Decidable (∀ sources, ∀ m ∈ ctx.changeModes sources, ∀ x,
    changePool m.destination = some x → ctx.canReceiveChange x = true))

/-- `ListedFirstStageSource` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ListedFirstStageSource :=
  inferInstanceAs (Decidable (∀ sources, ∀ m ∈ ctx.changeModes sources, ∀ x,
    changePool m.destination = some x → ctx.closures x = .firstStage → sources x = true))

/-- The facts about the context `ctx` that the wallet guarantees before it applies rules
V0 to V3:

* no usable value pool is in the state "not active" (`UsableActive`);
* every value pool that holds a payment is usable (`PaymentsUsable`);
* no value pool in the second stage of closure holds a payment (`NoSecondStagePayment`);
* the account can receive change only in a usable value pool that is not in the second
  stage of closure (`ReceiveChangeUsable`);
* every change mode that the change strategy lists has its change in a value pool in
  which the account can receive change (`ListedCanReceiveChange`);
* a change mode that the change strategy lists has its change in a value pool in the
  first stage of closure only if that value pool is a source value pool
  (`ListedFirstStageSource`).

The facts about listed change modes constrain only change modes with shielded change
outputs. -/
structure Guarantees (ctx : RuleContext) : Prop where
  /-- No usable value pool is in the state "not active". -/
  usableActive : ctx.UsableActive
  /-- Every value pool that holds a payment is usable. -/
  paymentsUsable : ctx.PaymentsUsable
  /-- No value pool in the second stage of closure holds a payment. -/
  noSecondStagePayment : ctx.NoSecondStagePayment
  /-- The account can receive change only in a usable value pool that is not in the
  second stage of closure. -/
  receiveChangeUsable : ctx.ReceiveChangeUsable
  /-- Every listed change mode has its change in a value pool in which the account can
  receive change. -/
  listedCanReceiveChange : ctx.ListedCanReceiveChange
  /-- A listed change mode has its change in a value pool in the first stage of closure
  only if that value pool is a source value pool. -/
  listedFirstStageSource : ctx.ListedFirstStageSource

/-- `ctx.Guarantees` holds exactly when each of its six facts holds. -/
theorem guarantees_iff (ctx : RuleContext) :
    ctx.Guarantees ↔
      (ctx.UsableActive ∧ ctx.PaymentsUsable ∧ ctx.NoSecondStagePayment ∧
        ctx.ReceiveChangeUsable ∧ ctx.ListedCanReceiveChange ∧
        ctx.ListedFirstStageSource) := by
  constructor
  · intro h
    exact ⟨h.usableActive, h.paymentsUsable, h.noSecondStagePayment, h.receiveChangeUsable,
      h.listedCanReceiveChange, h.listedFirstStageSource⟩
  · intro ⟨h1, h2, h3, h4, h5, h6⟩
    exact ⟨h1, h2, h3, h4, h5, h6⟩

/-- `ctx.Guarantees` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.Guarantees :=
  decidable_of_iff _ (guarantees_iff ctx).symm

/-- The guarantees do not depend on the dust action: if `ctx` has the guarantees, then so does
`ctx.withDustAction action`. -/
theorem Guarantees.withDustAction {ctx : RuleContext} (h : ctx.Guarantees)
    (action : DustAction) : (ctx.withDustAction action).Guarantees where
  usableActive := h.usableActive
  paymentsUsable := h.paymentsUsable
  noSecondStagePayment := h.noSecondStagePayment
  receiveChangeUsable := h.receiveChangeUsable
  listedCanReceiveChange := h.listedCanReceiveChange
  listedFirstStageSource := h.listedFirstStageSource

/-- Every source value pool of the candidate `c` is usable in the context `ctx`: for
every value pool `x`, if `0 < c.counts (.notes x)`, then `ctx.usable x = true`. -/
def SourcesUsable (ctx : RuleContext) (c : Candidate) : Prop :=
  ∀ x, 0 < c.counts (.notes x) → ctx.usable x = true

/-- `SourcesUsable` is decidable. -/
instance (ctx : RuleContext) (c : Candidate) : Decidable (ctx.SourcesUsable c) :=
  inferInstanceAs (Decidable (∀ x, 0 < c.counts (.notes x) → ctx.usable x = true))

end RuleContext

end InputSelection
