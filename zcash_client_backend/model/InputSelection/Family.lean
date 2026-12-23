import InputSelection.MostValuable
import InputSelection.ModeFeeBalance
import InputSelection.LeastCount

/-!
# Families of candidates, and the least sufficient count of a family

An attempt with several source value pools has its source value pools in the pool order. The
last of them is the last value pool of the attempt, and the others are the earlier value pools.
For fixed notes of the earlier value pools, one last value pool and one list of distinct
eligible notes of the last value pool, the family of candidates holds, for each count `a`, the
notes of the earlier value pools and the first `a` notes of the list (`Family`,
`Family.member`). The family consists of the members with the counts from 1 to the length of
the list.

The module holds these theorems:

* the step: the member with the count `a + 1` is the member with the count `a` and one more
  note in the last value pool, worth the value of the next note of the list
  (`Family.addsNote_member_succ`); members with positive counts have the same source value
  pools (`Family.sources_member_eq`), their spend counts and input totals agree
  (`Family.countsAgree_member`), and their input totals sum to at most `MAX_MONEY` when the
  eligible notes are worth at most `MAX_MONEY` in all
  (`Family.sumClasses_totals_member_le_maxMoney`);
* two families with the same last value pool, the same earlier notes outside the last value
  pool, and the same first `a` notes of their lists have the same member with the count `a`
  (`Family.member_eq_of_take_eq`, `Family.member_eq_of_earlier_eq_off_last`,
  `Family.member_eq_of_order_eq_take`);
* in a lower-bound mode, under a fee rule, a sufficient member stays sufficient with a greater
  count (`Family.sufficient_member_of_le`);
* for one change mode: when the floor of the eligible notes is the floor of the fee rule, the
  eligible notes are worth at most `MAX_MONEY` in all, the change mode is a lower-bound mode for
  the members, and some member with a positive count is sufficient in it, the checked mode fee
  in that change mode of every member is present (`Family.modeFeeUnder?_isSome_member`);
* a member whose layout is within the limits stays within the limits with a smaller count
  (`Family.withinLimits_member_of_le`);
* the evaluation of a member is `balanceInModeUnder` on its inputs (`Family.evaluate`), and the
  probe of a member is a result of the evaluation and the test of the change threshold
  (`Family.meetsThreshold`, `Family.probe`); each of them is the function of the candidate of
  the member (`Candidate.evaluate`, `Candidate.meetsThreshold`, `Candidate.probe`, module
  `ModeFeeBalance`); under a fee rule, the probe returns `true` exactly when the member is
  sufficient (`Family.probe_eq_true_iff`);
* the least sufficient count of a family by the binary search `LeastCount.least`
  (`Family.leastCount`): in a lower-bound mode, the function returns `none` exactly when no
  member of the range is sufficient (`Family.leastCount_eq_none_iff`), and a returned count is
  sufficient and no smaller count of the range is (`Family.leastCount_sound`,
  `Family.not_sufficient_of_lt_leastCount`);
* two families with the same members on a range have the same least sufficient count and the
  same evaluations there (`Family.leastCount_eq_of_member_eq`, `Family.probes_eq_of_member_eq`);
* the least sufficient count is within the limits whenever some member of the range is
  sufficient and within the limits (`Family.leastCount_of_sufficient_withinLimits`), and no
  member is both when the member with the least sufficient count is not within the limits
  (`Family.not_withinLimits_of_leastCount`);
* for the family of the most valuable notes (`MostValuableArrangement.family`), the least
  sufficient count is within the limits whenever a witness exists
  (`MostValuableArrangement.leastCount_family`,
  `MostValuableArrangement.leastCount_family_cap`). The witness is a selection of the same
  eligible notes that is sufficient in the same change mode and within the limits there, with
  the earlier counts of the family, a count from 1 to `hi` in the last value pool, and the count
  0 in every other value pool. A selection with a greater count in the last value pool is no
  witness: the search over `1 … hi` can then return `none`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Families of candidates -/

/-- A family of candidates of an attempt with several source value pools. The argument `e` is
the eligible notes of the attempt. The source value pools of the attempt are in the pool order;
the last of them is the last value pool, and the others are the earlier value pools. The
structure holds the notes of the earlier value pools as a selection, the last value pool, and a
list of distinct eligible notes of the last value pool (`Family.order`). The member with the
count `a` holds the notes of the selection in every value pool other than the last value pool,
and the first `a` notes of the list in the last value pool (`Family.member`). The family
consists of the members with the counts from 1 to the length of the list.

For each choice of the earlier counts, the wallet uses up to two families, as its policy for
the selection of notes says. In both, the selection holds the most valuable notes of each
earlier value pool. In the family of the most valuable notes (`MostValuableArrangement.family`),
the list holds every eligible note of the last value pool, most valuable first. In the other
family, the list holds them in the order by age: by position within each lock class, the
eligible notes of the preferred lock class first. The structure also permits any list of
distinct eligible notes of the last value pool, such as the first notes of a longer list, and a
selection with notes that are not the most valuable ones. The statements within a family hold
for every such family, and for every value pool as the last value pool; no theorem uses the
pool order. The transfer from an arbitrary selection to the least sufficient count holds for
the family of the most valuable notes (`MostValuableArrangement.leastCount_family`), and so for
a family whose list is the first notes of its list, up to their number
(`Family.member_eq_of_order_eq_take`). -/
structure Family {floor : Nat} (e : EligibleNotes floor) where
  /-- The notes of the earlier value pools. The notes of this selection in the last value pool
  are not part of any member. -/
  earlier : Selection e
  /-- The last value pool. -/
  last : Pool
  /-- The list of eligible notes of the last value pool, in the order of the family. -/
  order : List Note
  /-- No two notes of the list have the same position. -/
  distinctPositions : Note.DistinctPositions order
  /-- Each note of the list is an eligible note of the last value pool. -/
  mem_eligible : ∀ note ∈ order, note ∈ e.notes last

namespace Family

variable {floor : Nat} {e : EligibleNotes floor}

/-- The member of a family with a count. The argument `F` is the family, and `a` is the count.
The selection holds the notes of `F.earlier` in every value pool other than `F.last`, and the
first `a` notes of `F.order` in `F.last`: `Pool.update F.earlier.notes F.last (F.order.take a)`.
For the count 0, the selection holds no note in `F.last`. For a count greater than the length of
the list, the selection holds every note of the list in `F.last`. -/
def member (F : Family e) (a : Nat) : Selection e :=
  { notes := Pool.update F.earlier.notes F.last (F.order.take a)
    distinctPositions := fun x => by
      by_cases hx : x = F.last
      · rw [hx, Pool.update_self]
        exact Note.DistinctPositions.sublist (List.take_sublist a F.order) F.distinctPositions
      · rw [Pool.update_of_ne hx]
        exact F.earlier.distinctPositions x
    mem_eligible := fun x note h => by
      by_cases hx : x = F.last
      · rw [hx, Pool.update_self] at h
        rw [hx]
        exact F.mem_eligible note (List.mem_of_mem_take h)
      · rw [Pool.update_of_ne hx] at h
        exact F.earlier.mem_eligible x note h }

/-- The member with the count `a` holds the first `a` notes of the list in the last value
pool. -/
theorem member_notes_last (F : Family e) (a : Nat) : (F.member a).notes F.last = F.order.take a :=
  Pool.update_self _ _ _

/-- The member with the count `a` holds the notes of `F.earlier` in every value pool other than
the last value pool. -/
theorem member_notes_of_ne (F : Family e) (a : Nat) {y : Pool} (hy : y ≠ F.last) :
    (F.member a).notes y = F.earlier.notes y :=
  Pool.update_of_ne hy _ _

/-- The candidate of the member with the count `a` is the candidate of the notes
`Pool.update F.earlier.notes F.last (F.order.take a)`. -/
theorem member_candidate (F : Family e) (a : Nat) :
    (F.member a).candidate =
      Candidate.ofNotes (Pool.update F.earlier.notes F.last (F.order.take a)) :=
  rfl

/-- The spend count of the member with the count `a` in the last value pool is the lesser of
`a` and the length of the list. -/
theorem counts_member_last (F : Family e) (a : Nat) :
    (F.member a).candidate.counts (.notes F.last) = min a F.order.length := by
  show ((F.member a).notes F.last).length = min a F.order.length
  rw [member_notes_last, List.length_take]

/-- The spend count of a member in every value pool other than the last value pool is the
number of notes of `F.earlier` there. -/
theorem counts_member_of_ne (F : Family e) (a : Nat) {y : Pool} (hy : y ≠ F.last) :
    (F.member a).candidate.counts (.notes y) = (F.earlier.notes y).length := by
  show ((F.member a).notes y).length = (F.earlier.notes y).length
  rw [member_notes_of_ne F a hy]

/-- Each spend count of the member with the count `a` is at most the spend count of the member
with the count `b` in the same input class, when `a ≤ b`. -/
theorem counts_member_le (F : Family e) {a b : Nat} (hab : a ≤ b) (k : InputClass) :
    (F.member a).candidate.counts k ≤ (F.member b).candidate.counts k :=
  Candidate.ofNotes_counts_le (fun y => by
    show (F.member a).candidate.counts (.notes y) ≤ (F.member b).candidate.counts (.notes y)
    by_cases hy : y = F.last
    · rw [hy, counts_member_last, counts_member_last]
      omega
    · rw [counts_member_of_ne F a hy, counts_member_of_ne F b hy]
      exact Nat.le_refl _) k

/-- Members with counts at least the length of the list have the same candidate. If
`F.order.length ≤ a`, then the member with the count `a + 1` has the candidate of the member with
the count `a`. -/
theorem member_succ_candidate_of_length_le (F : Family e) {a : Nat} (h : F.order.length ≤ a) :
    (F.member (a + 1)).candidate = (F.member a).candidate := by
  rw [member_candidate, member_candidate, List.take_of_length_le h,
    List.take_of_length_le (Nat.le_succ_of_le h)]

/-! ## Families with the same members -/

/-- Two families with the same member. Let the families `F` and `G` have the same last value
pool, let their earlier notes agree in every value pool other than the last value pool, and let
the first `a` notes of their lists be the same. Then their members with the count `a` are the
same selection. -/
theorem member_eq_of_take_eq {F G : Family e} {a : Nat} (hlast : G.last = F.last)
    (hearlier : ∀ y, y ≠ F.last → G.earlier.notes y = F.earlier.notes y)
    (horder : G.order.take a = F.order.take a) : G.member a = F.member a := by
  apply Selection.ext
  funext y
  by_cases hy : y = F.last
  · rw [hy, ← hlast, member_notes_last, hlast, member_notes_last, horder]
  · have hyG : y ≠ G.last := by
      rw [hlast]
      exact hy
    rw [member_notes_of_ne G a hyG, member_notes_of_ne F a hy, hearlier y hy]

/-- The notes of `earlier` in the last value pool are not part of any member. Two families with
the same last value pool and the same list, whose earlier notes agree in every value pool other
than the last value pool, have the same member for every count. -/
theorem member_eq_of_earlier_eq_off_last {F G : Family e} (hlast : G.last = F.last)
    (hearlier : ∀ y, y ≠ F.last → G.earlier.notes y = F.earlier.notes y)
    (horder : G.order = F.order) (a : Nat) : G.member a = F.member a :=
  member_eq_of_take_eq hlast hearlier (by rw [horder])

/-- The first notes of a list. Let the list of `G` be the first `k` notes of the list of `F`,
let the two families have the same last value pool, and let their earlier notes agree in every
value pool other than the last value pool. Then the two families have the same member for every
count `a ≤ k`. -/
theorem member_eq_of_order_eq_take {F G : Family e} {k a : Nat} (hlast : G.last = F.last)
    (hearlier : ∀ y, y ≠ F.last → G.earlier.notes y = F.earlier.notes y)
    (horder : G.order = F.order.take k) (ha : a ≤ k) : G.member a = F.member a :=
  member_eq_of_take_eq hlast hearlier (by rw [horder, List.take_take, Nat.min_eq_left ha])

/-! ## The step from one member to the next -/

/-- The note at the position `a` of the list is worth more than the floor of the eligible
notes. -/
theorem floor_lt_value_getElem (F : Family e) {a : Nat} (ha : a < F.order.length) :
    floor < F.order[a].value :=
  e.floor_lt_value F.last F.order[a] (F.mem_eligible _ (List.getElem_mem ha))

/-- The step. Let `a < F.order.length`. The candidate of the member with the count `a + 1` is
the candidate of the member with the count `a` with one more note in the last value pool, worth
`F.order[a].value`: `Candidate.AddsNote` holds for the value pool `F.last` and that value. -/
theorem addsNote_member_succ (F : Family e) {a : Nat} (ha : a < F.order.length) :
    (F.member a).candidate.AddsNote (F.member (a + 1)).candidate (.notes F.last) F.order[a].value :=
  Candidate.addsNote_ofNotes_update_take_succ F.earlier.notes F.last ha

/-- Let `1 ≤ a` and `0 < F.order.length`. Then the last value pool is a source value pool of the
member with the count `a`. -/
theorem counts_member_last_pos (F : Family e) {a : Nat} (ha : 1 ≤ a)
    (hlen : 0 < F.order.length) : 0 < (F.member a).candidate.counts (.notes F.last) := by
  rw [counts_member_last]
  omega

/-- Members with positive counts have the same source value pools. If `1 ≤ a` and `1 ≤ b`, then
the member with the count `a` and the member with the count `b` have the same source value
pools. -/
theorem sources_member_eq (F : Family e) {a b : Nat} (ha : 1 ≤ a) (hb : 1 ≤ b) :
    (F.member a).candidate.sources = (F.member b).candidate.sources := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff, Candidate.sources_eq_true_iff]
  by_cases hy : y = F.last
  · rw [hy, counts_member_last, counts_member_last]
    omega
  · rw [counts_member_of_ne F a hy, counts_member_of_ne F b hy]

/-- The lower-bound mode is the same for all members with positive counts. If `1 ≤ a` and
`1 ≤ b`, then `m` is a lower-bound mode for the member with the count `a` exactly when `m` is a
lower-bound mode for the member with the count `b`. -/
theorem lowerBoundMode_member_iff (F : Family e) {a b : Nat} (ha : 1 ≤ a) (hb : 1 ≤ b)
    (ctx : RuleContext) (m : ChangeMode) :
    LowerBoundMode ctx (F.member a).candidate m ↔ LowerBoundMode ctx (F.member b).candidate m :=
  lowerBoundMode_iff_of_sources_eq (F.sources_member_eq ha hb) ctx m

/-- The spend counts and the input totals of every member agree. -/
theorem countsAgree_member (F : Family e) (a : Nat) : (F.member a).candidate.CountsAgree :=
  Selection.countsAgree_candidate _

/-- Let the eligible notes be worth at most `MAX_MONEY` in all. Then the input totals of every
member sum to at most `MAX_MONEY`. -/
theorem sumClasses_totals_member_le_maxMoney (F : Family e) (hrange : e.totalValue ≤ MAX_MONEY)
    (a : Nat) : sumClasses (F.member a).candidate.totals ≤ MAX_MONEY :=
  Selection.sumClasses_totals_le_maxMoney hrange _

/-! ## "Sufficient" with a greater count, and "within the limits" with a smaller count -/

/-- A sufficient member stays sufficient with a greater count, in a lower-bound mode.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule`. The eligible notes are worth at most `MAX_MONEY` in all. The change mode `m` is a
lower-bound mode for the member with the count `a`, and `1 ≤ a ≤ b`.

Conclusion: if the member with the count `a` is sufficient in `m`, then the member with the
count `b` is sufficient in `m`. -/
theorem sufficient_member_of_le {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {a b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member a).candidate m) (ha : 1 ≤ a) (hab : a ≤ b)
    (h : Sufficient ctx (F.member a).candidate m) : Sufficient ctx (F.member b).candidate m := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hab
  induction d with
  | zero => exact h
  | succ d ih =>
    have hprev := ih (Nat.le_add_right a d)
    by_cases hk : a + d < F.order.length
    · have hlbk := (F.lowerBoundMode_member_iff (b := a + d) ha (by omega) ctx m).mp hlb
      exact sufficient_of_addNote hfee (F.countsAgree_member (a + d)) hlbk
        (F.addsNote_member_succ hk) (F.counts_member_last_pos (by omega) (by omega))
        (Nat.le_of_lt (F.floor_lt_value_getElem hk))
        (F.sumClasses_totals_member_le_maxMoney hrange (a + d + 1)) hprev
    · rw [← Nat.add_assoc, F.member_succ_candidate_of_length_le (by omega)]
      exact hprev

/-- A member whose layout is within the limits stays within the limits with a smaller count.
Let the size estimate of `lctx` satisfy `EstimateMonotone`, and let `a ≤ b`. If the layout of
the member with the count `b` in the change mode `m` is within the limits, then the layout of
the member with the count `a` in `m` is within the limits. -/
theorem withinLimits_member_of_le {limits : Limits} {lctx : LayoutContext} {ctx : RuleContext}
    {m : ChangeMode} {F : Family e} {a b : Nat} (hmono : lctx.EstimateMonotone) (hab : a ≤ b)
    (h : limits.WithinLimits lctx (lctx.layout ctx m (F.member b).candidate.counts)) :
    limits.WithinLimits lctx (lctx.layout ctx m (F.member a).candidate.counts) :=
  Decidable.byContradiction fun hbreak =>
    Limits.not_withinLimits_of_counts_le hmono hbreak (F.counts_member_le hab) h

/-! ## The checked mode fee along a family -/

/-- The checked mode fee of every member is present when some member is sufficient. The
statement is about one change mode `m`.

Hypotheses: `ctx` has the mode fee under `rule`. The floor of the eligible notes is the floor of
`rule`, and the eligible notes are worth at most `MAX_MONEY` in all. The change mode `m` is a
lower-bound mode for the member with the count 1. The member with a count `b` with `1 ≤ b` is
sufficient in `m`.

Conclusion: for every count `a`, the checked mode fee for `m` and the spend counts of the member
with the count `a` holds an amount. For `a ≤ b`, the mode fee is at most that of the member
with the count `b`; for `b < a`, the member with the count `a` is sufficient. -/
theorem modeFeeUnder?_isSome_member {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m) (hb : 1 ≤ b)
    (hsuff : Sufficient ctx (F.member b).candidate m) (a : Nat) :
    (lctx.modeFeeUnder? rule ctx m (F.member a).candidate.counts).isSome := by
  cases Nat.lt_or_ge b a with
  | inl hlt =>
    have hlbb := (F.lowerBoundMode_member_iff (Nat.le_refl 1) hb ctx m).mp hlb
    exact admissible_modeFeeUnder?_isSome hfee
      (sufficient_member_of_le hfee hrange hlbb hb (Nat.le_of_lt hlt) hsuff).admissible
  | inr hge =>
    exact LayoutContext.modeFeeUnder?_isSome_of_counts_le (F.counts_member_le hge)
      (admissible_modeFeeUnder?_isSome hfee hsuff.admissible)

/-- No probe of a family with a sufficient member has the error of an unavailable fee. Under the
hypotheses of `Family.modeFeeUnder?_isSome_member`, let `inputs` hold the spend counts and the
input totals of the member with the count `a`: `inputs.toCandidate = (F.member a).candidate`.
Then `balanceInModeUnder lctx rule ctx m inputs` is not `.error .feeUnavailable`. -/
theorem balanceInModeUnder_ne_feeUnavailable {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {b a : Nat}
    {inputs : BalanceInputs} (hfee : ctx.HasModeFee lctx rule)
    (hrange : e.totalValue ≤ MAX_MONEY) (hlb : LowerBoundMode ctx (F.member 1).candidate m)
    (hb : 1 ≤ b) (hsuff : Sufficient ctx (F.member b).candidate m)
    (hinputs : inputs.toCandidate = (F.member a).candidate) :
    balanceInModeUnder lctx rule ctx m inputs ≠ .error .feeUnavailable := by
  intro herr
  obtain ⟨_, hgt⟩ := (balanceInModeUnder_eq_feeUnavailable_iff lctx rule ctx m inputs).mp herr
  have hsome := modeFeeUnder?_isSome_member hfee hrange hlb hb hsuff a
  have hcounts : inputs.counts = (F.member a).candidate.counts := congrArg Candidate.counts hinputs
  rw [LayoutContext.modeFeeUnder?_isSome_iff, ← hcounts] at hsome
  omega

/-! ## The probe of the binary search -/

/-- The inputs of `balanceInMode` for a member. The argument `F` is the family, and `a` is the
count. When each input total of the member is at most `MAX_MONEY`, the result holds the spend
counts of the member and its input totals as amounts of type `Zatoshis`. Otherwise the input
totals of the member cannot be represented as amounts, and the result is `none`. The result is
`(F.member a).candidate.inputs?`. -/
def memberInputs? (F : Family e) (a : Nat) : Option BalanceInputs :=
  (F.member a).candidate.inputs?

/-- Inputs that `F.memberInputs? a` returns have the candidate of the member with the count
`a`. -/
theorem memberInputs?_toCandidate {F : Family e} {a : Nat} {inputs : BalanceInputs}
    (h : F.memberInputs? a = some inputs) : inputs.toCandidate = (F.member a).candidate :=
  Candidate.toCandidate_of_inputs?_eq_some h

/-- If each input total of the member with the count `a` is at most `MAX_MONEY`, then
`F.memberInputs? a` returns inputs. -/
theorem memberInputs?_eq_some_of_le {F : Family e} {a : Nat}
    (h : ∀ k, (F.member a).candidate.totals k ≤ MAX_MONEY) :
    ∃ inputs, F.memberInputs? a = some inputs :=
  Candidate.exists_inputs?_eq_some_of_le h

/-- The evaluation of a member. The argument `F` is the family, `lctx` is the layout context,
`rule` is the fee rule, `ctx` is the context of the rules, `m` is the change mode, and `a` is
the count. The result is `(F.memberInputs? a).map (balanceInModeUnder lctx rule ctx m)`, with
three kinds of value:

* `none`: an input total of the member is above `MAX_MONEY`, so the inputs of
  `balanceInModeUnder` cannot be formed;
* `some (.error err)`: `balanceInModeUnder` returns the error `err` for the inputs of the member,
  the error of an unavailable fee included;
* `some (.ok res)`: `balanceInModeUnder` returns the balance `res`.

The result is the evaluation of the candidate of the member,
`(F.member a).candidate.evaluate lctx rule ctx m`. -/
def evaluate (F : Family e) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (a : Nat) : Option (Except ModeError TransactionBalance) :=
  (F.member a).candidate.evaluate lctx rule ctx m

/-- The test of the change threshold for a member. The arguments are those of
`Family.evaluate`. The result is `true` exactly when the surplus of the member with the count
`a` for the mode fee under `rule` is at least the change threshold of `m`:
`(F.member a).candidate.meetsThreshold lctx rule ctx m`. -/
def meetsThreshold (F : Family e) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (a : Nat) : Bool :=
  (F.member a).candidate.meetsThreshold lctx rule ctx m

/-- The probe of the binary search for a family. The arguments are those of `Family.evaluate`.
The result is `true` when the evaluation of the member with the count `a` returns a balance
(`some (.ok res)`) and the member passes the test of the change threshold
(`Family.meetsThreshold`). The result is `false` when the input totals of the member cannot be
represented as amounts, and when `balanceInModeUnder` returns an error, the error of an
unavailable fee included. The result is the probe of the candidate of the member,
`(F.member a).candidate.probe lctx rule ctx m`. -/
def probe (F : Family e) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (a : Nat) : Bool :=
  (F.member a).candidate.probe lctx rule ctx m

/-- The probe returns `true` exactly when the member is sufficient. Let `ctx` have the mode fee
under `rule`. Then `F.probe lctx rule ctx m a` is `true` exactly when the member with the count
`a` is sufficient in `m`. -/
theorem probe_eq_true_iff {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    (hfee : ctx.HasModeFee lctx rule) (F : Family e) (m : ChangeMode) (a : Nat) :
    F.probe lctx rule ctx m a = true ↔ Sufficient ctx (F.member a).candidate m :=
  Candidate.probe_eq_true_iff hfee (F.member a).candidate m

/-- Two families with the same member with the count `a` have the same probe at `a`. -/
theorem probe_eq_of_member_eq {F G : Family e} {a : Nat} (h : G.member a = F.member a)
    (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext) (m : ChangeMode) :
    G.probe lctx rule ctx m a = F.probe lctx rule ctx m a := by
  unfold probe
  rw [h]

/-! ## The least sufficient count of a family -/

/-- The least sufficient count of a family. The argument `F` is the family, `lctx` is the layout
context, `rule` is the fee rule, `ctx` is the context of the rules, `m` is the change mode, and
`hi` is the greatest count of the range. The result is
`LeastCount.least (F.probe lctx rule ctx m) 1 hi`: the binary search for a count from 1 to `hi`
whose member passes the probe. In the wallet, `hi` is the lesser of the cap of the last value
pool and the number of its eligible notes. The wallet ends its search with the error of the fee
rule when a probe returns that error; this function has no error, and a probe with an error has
the value `false`. -/
def leastCount (F : Family e) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (hi : Nat) : Option Nat :=
  LeastCount.least (F.probe lctx rule ctx m) 1 hi

/-- Two families with the same members on a range have the same least sufficient count there.
Let the families `F` and `G` have the same member for every count `a` with `1 ≤ a ≤ hi`. Then
`G.leastCount lctx rule ctx m hi = F.leastCount lctx rule ctx m hi`. -/
theorem leastCount_eq_of_member_eq {F G : Family e} {hi : Nat}
    (h : ∀ a, 1 ≤ a → a ≤ hi → G.member a = F.member a) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    G.leastCount lctx rule ctx m hi = F.leastCount lctx rule ctx m hi :=
  LeastCount.least_congr fun a ha hahi => probe_eq_of_member_eq (h a ha hahi) lctx rule ctx m

/-- Two families with the same members on a range have the same evaluations there. Let the
families `F` and `G` have the same member for every count `a` with `1 ≤ a ≤ hi`. Then the binary
searches of `G.leastCount lctx rule ctx m hi` and `F.leastCount lctx rule ctx m hi` evaluate the
probe at the same counts, in the same order. -/
theorem probes_eq_of_member_eq {F G : Family e} {hi : Nat}
    (h : ∀ a, 1 ≤ a → a ≤ hi → G.member a = F.member a) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes (G.probe lctx rule ctx m) 1 hi =
      LeastCount.probes (F.probe lctx rule ctx m) 1 hi :=
  LeastCount.probes_congr fun a ha hahi => probe_eq_of_member_eq (h a ha hahi) lctx rule ctx m

/-- The probe is kept upward on every range from 1, in a lower-bound mode. Let `ctx` have the
mode fee under `rule`, let the eligible notes be over the floor of `rule` and worth at most
`MAX_MONEY` in all, and let `m` be a lower-bound mode for the member with the count 1. Then
`F.probe lctx rule ctx m` is kept upward on `1 … hi`. -/
theorem keptUpward_probe {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m) (hi : Nat) :
    LeastCount.KeptUpward (F.probe lctx rule ctx m) 1 hi := by
  intro k _ hk hp
  rw [probe_eq_true_iff hfee] at hp ⊢
  exact sufficient_member_of_le hfee hrange
    ((F.lowerBoundMode_member_iff (Nat.le_refl 1) hk ctx m).mp hlb) hk (Nat.le_succ k) hp

/-- Soundness. Let `ctx` have the mode fee under `rule`. A count `a` that
`F.leastCount lctx rule ctx m hi` returns satisfies `1 ≤ a ≤ hi`, and the member with the count
`a` is sufficient in `m`. -/
theorem leastCount_sound {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {F : Family e} {m : ChangeMode} {hi a : Nat} (hfee : ctx.HasModeFee lctx rule)
    (h : F.leastCount lctx rule ctx m hi = some a) :
    1 ≤ a ∧ a ≤ hi ∧ Sufficient ctx (F.member a).candidate m := by
  obtain ⟨hlo, hhi, hp⟩ := LeastCount.least_sound h
  exact ⟨hlo, hhi, (probe_eq_true_iff hfee F m a).mp hp⟩

/-- No count. Let `ctx` have the mode fee under `rule`, let the eligible notes be over the floor
of `rule` and worth at most `MAX_MONEY` in all, and let `m` be a lower-bound mode for the member
with the count 1. Then `F.leastCount lctx rule ctx m hi` returns `none` exactly when no member
with a count from 1 to `hi` is sufficient in `m`. -/
theorem leastCount_eq_none_iff {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m) (hi : Nat) :
    F.leastCount lctx rule ctx m hi = none ↔
      ∀ a, 1 ≤ a → a ≤ hi → ¬ Sufficient ctx (F.member a).candidate m := by
  unfold leastCount
  rw [LeastCount.least_eq_none_iff (keptUpward_probe hfee hrange hlb hi)]
  constructor
  · intro h a ha hahi hsuff
    have hp := h a ha hahi
    rw [(probe_eq_true_iff hfee F m a).mpr hsuff] at hp
    exact Bool.noConfusion hp
  · intro h a ha hahi
    cases hp : F.probe lctx rule ctx m a with
    | false => rfl
    | true => exact absurd ((probe_eq_true_iff hfee F m a).mp hp) (h a ha hahi)

/-- Minimality. Under the hypotheses of `Family.leastCount_eq_none_iff`, if
`F.leastCount lctx rule ctx m hi` returns `a`, then no member with a count `k` with `1 ≤ k < a`
is sufficient in `m`. -/
theorem not_sufficient_of_lt_leastCount {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    {hi a k : Nat} (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m)
    (h : F.leastCount lctx rule ctx m hi = some a) (hk : 1 ≤ k) (hka : k < a) :
    ¬ Sufficient ctx (F.member k).candidate m := by
  intro hsuff
  have hp := LeastCount.eq_false_of_lt_least (keptUpward_probe hfee hrange hlb hi) h hk hka
  rw [(probe_eq_true_iff hfee F m k).mpr hsuff] at hp
  exact Bool.noConfusion hp

/-! ## The least sufficient count and the limits -/

/-- The least sufficient count is within the limits.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule` and worth at most `MAX_MONEY` in all. The size estimate of `lctx` satisfies
`EstimateMonotone`. The member with a count `b` with `1 ≤ b ≤ hi` is sufficient in `m`, its
layout in `m` is within the limits, and `m` is a lower-bound mode for it.

Conclusion: `F.leastCount lctx rule ctx m hi` returns a count `a` with `a ≤ b`. The member with
the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem leastCount_of_sufficient_withinLimits {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {limits : Limits} {e : EligibleNotes rule.floor} {F : Family e}
    {m : ChangeMode} {b hi : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hrange : e.totalValue ≤ MAX_MONEY) (hmono : lctx.EstimateMonotone) (hb : 1 ≤ b)
    (hbhi : b ≤ hi) (hlb : LowerBoundMode ctx (F.member b).candidate m)
    (hsuff : Sufficient ctx (F.member b).candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m (F.member b).candidate.counts)) :
    ∃ a, F.leastCount lctx rule ctx m hi = some a ∧ a ≤ b ∧
      Sufficient ctx (F.member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m (F.member a).candidate.counts) := by
  have hlb1 := (F.lowerBoundMode_member_iff (Nat.le_refl 1) hb ctx m).mpr hlb
  have hup := keptUpward_probe hfee hrange hlb1 hi
  obtain ⟨a, ha, hab⟩ :=
    LeastCount.least_le_of_true hup hb hbhi ((probe_eq_true_iff hfee F m b).mpr hsuff)
  obtain ⟨_, _, hsuffa⟩ := leastCount_sound hfee ha
  exact ⟨a, ha, hab, hsuffa, withinLimits_member_of_le hmono hab hwithin⟩

/-- No member is sufficient and within the limits when the member with the least sufficient
count is not within the limits. Under the hypotheses of `Family.leastCount_eq_none_iff`, and
with a size estimate of `lctx` that satisfies `EstimateMonotone`, let
`F.leastCount lctx rule ctx m hi` return `a`, and let the layout of the member with the count
`a` in `m` not be within the limits. Then, for every count `b` with `1 ≤ b`, the member with the
count `b` is not sufficient in `m`, or its layout in `m` is not within the limits. -/
theorem not_withinLimits_of_leastCount {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {limits : Limits} {e : EligibleNotes rule.floor} {F : Family e}
    {m : ChangeMode} {hi a : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hrange : e.totalValue ≤ MAX_MONEY) (hmono : lctx.EstimateMonotone)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m)
    (h : F.leastCount lctx rule ctx m hi = some a)
    (hbreak : ¬ limits.WithinLimits lctx (lctx.layout ctx m (F.member a).candidate.counts))
    (b : Nat) (hb : 1 ≤ b) (hsuff : Sufficient ctx (F.member b).candidate m) :
    ¬ limits.WithinLimits lctx (lctx.layout ctx m (F.member b).candidate.counts) := by
  intro hwithin
  cases Nat.lt_or_ge b a with
  | inl hlt => exact not_sufficient_of_lt_leastCount hfee hrange hlb h hb hlt hsuff
  | inr hge => exact hbreak (withinLimits_member_of_le hmono hge hwithin)

end Family

/-! ## The family of the most valuable notes -/

namespace MostValuableArrangement

variable {floor : Nat} {e : EligibleNotes floor}

/-- The family of the most valuable notes. The argument `A` is an arrangement of the eligible
notes ordered most valuable first, `n` is the note counts of the earlier value pools, and `x`
is the last value pool. The family holds the most valuable notes for `n` (`A.mostValuable n`) as
the notes of the earlier value pools, and the list `A.notes x` of every eligible note of `x`,
most valuable first. The value `n x` is not part of any member. The member with the count `b`
has the candidate of the most valuable notes for `Pool.update n x b`
(`MostValuableArrangement.member_family_candidate`). -/
def family (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool) : Family e :=
  { earlier := A.mostValuable n
    last := x
    order := A.notes x
    distinctPositions := Note.DistinctPositions.perm (A.perm x).symm (e.distinctPositions x)
    mem_eligible := fun _ h => (A.perm x).mem_iff.mp h }

/-- The member of the family of the most valuable notes with the count `b` holds the most
valuable notes for the note counts `Pool.update n x b`. -/
theorem member_family_notes (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool)
    (b : Nat) : ((A.family n x).member b).notes = (A.mostValuable (Pool.update n x b)).notes := by
  funext y
  by_cases hy : y = x
  · rw [hy]
    show Pool.update (A.mostValuable n).notes x ((A.notes x).take b) x =
      (A.notes x).take (Pool.update n x b x)
    rw [Pool.update_self, Pool.update_self]
  · show Pool.update (A.mostValuable n).notes x ((A.notes x).take b) y =
      (A.notes y).take (Pool.update n x b y)
    rw [Pool.update_of_ne hy, Pool.update_of_ne hy]
    rfl

/-- The member of the family of the most valuable notes with the count `b` has the candidate of
the most valuable notes for the note counts `Pool.update n x b`. -/
theorem member_family_candidate (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool)
    (b : Nat) :
    ((A.family n x).member b).candidate = (A.mostValuable (Pool.update n x b)).candidate := by
  unfold Selection.candidate
  rw [member_family_notes]

/-- The least count of the family of the most valuable notes is within the limits.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule` and worth at most `MAX_MONEY` in all. The size estimate of `lctx` satisfies
`EstimateMonotone`. The witness `s` is a selection of the same eligible notes with the note
counts `Pool.update n x b` and `1 ≤ b ≤ hi`: the count `n y` in every value pool `y` other than
`x`, and `b` in `x`. Its candidate is sufficient in `m`, `m` is a lower-bound mode for it,
and its layout in `m` is within the limits.

Conclusion: `(A.family n x).leastCount lctx rule ctx m hi` returns a count `a` with `a ≤ b`. The
member with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem leastCount_family {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {e : EligibleNotes rule.floor} {A : MostValuableArrangement e}
    {m : ChangeMode} {s : Selection e} {n : NoteCounts} {x : Pool} {b hi : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hmono : lctx.EstimateMonotone) (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) (hbhi : b ≤ hi) (hlb : LowerBoundMode ctx s.candidate m)
    (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (A.family n x).leastCount lctx rule ctx m hi = some a ∧ a ≤ b ∧
      Sufficient ctx ((A.family n x).member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member a).candidate.counts) := by
  obtain ⟨hsuffmv, hiff⟩ := A.dominance hrange hlb hsuff limits lctx
  have hmember : ((A.family n x).member b).candidate =
      (A.mostValuable (NoteCounts.ofNotes s.notes)).candidate := by
    rw [member_family_candidate, hcounts]
  have hmvcounts :
      (A.mostValuable (NoteCounts.ofNotes s.notes)).candidate.counts = s.candidate.counts :=
    A.counts_mostValuable_candidate_counts s
  have hlbb : LowerBoundMode ctx ((A.family n x).member b).candidate m := by
    rw [hmember]
    exact (lowerBoundMode_iff_of_counts_eq hmvcounts ctx m).mpr hlb
  have hsuffb : Sufficient ctx ((A.family n x).member b).candidate m := by
    rw [hmember]
    exact hsuffmv
  have hwithinb :
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member b).candidate.counts) := by
    rw [hmember]
    exact hiff.mpr hwithin
  exact Family.leastCount_of_sufficient_withinLimits hfee hrange hmono hb hbhi hlbb hsuffb hwithinb

/-- The least count of the family of the most valuable notes is within the limits, for the range
of the wallet: the counts from 1 to the lesser of the cap of `x` and the number of eligible
notes of `x`.

Hypotheses: those of `MostValuableArrangement.leastCount_family` without the bound `b ≤ hi`, and
with a size estimate of `lctx` that has the three properties of `LayoutContext.ValidEstimate`.
The bound on `b` follows: `b` is at most the cap of `x`, because the layout of `s` is within the
limits (`Limits.counts_le_cap`), and at most the number of eligible notes of `x`, because `s` is
a selection of them.

Conclusion: the conclusion of `MostValuableArrangement.leastCount_family` for
`hi = min (limits.cap lctx ctx.closures x) (e.notes x).length`. -/
theorem leastCount_family_cap {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {e : EligibleNotes rule.floor} {A : MostValuableArrangement e}
    {m : ChangeMode} {s : Selection e} {n : NoteCounts} {x : Pool} {b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (A.family n x).leastCount lctx rule ctx m
          (min (limits.cap lctx ctx.closures x) (e.notes x).length) = some a ∧ a ≤ b ∧
      Sufficient ctx ((A.family n x).member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member a).candidate.counts) := by
  have hbx : s.candidate.counts (.notes x) = b := by
    show NoteCounts.ofNotes s.notes x = b
    rw [hcounts, Pool.update_self]
  have hcap := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hwithin
  have hlen := s.counts_le x
  rw [hbx] at hcap hlen
  exact leastCount_family hfee hrange hvalid.monotone hcounts hb (Nat.le_min.mpr ⟨hcap, hlen⟩)
    hlb hsuff hwithin

end MostValuableArrangement

end InputSelection
