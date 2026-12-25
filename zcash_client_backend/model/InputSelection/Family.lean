import InputSelection.MostValuable
import InputSelection.ModeFeeBalance
import InputSelection.LeastCount

/-!
# Families of candidates

An attempt with several source value pools has its source value pools in the pool order. The last of
them is the last value pool of the attempt, and the others are the earlier value pools. For fixed
notes of the earlier value pools, one last value pool and one list of distinct eligible notes of the
last value pool, the family of candidates holds, for each count `a`, the notes of the earlier value
pools and the first `a` notes of the list (`Family`, `Family.member`). Every candidate also spends
the transparent outputs of the attempt (`EligibleNotes.outputs`). The family consists of the members
with the counts from 1 to the length of the list.

The module holds these theorems:

* the step: the member with the count `a + 1` is the member with the count `a` and one more note in
  the last value pool, worth the value of the next note of the list (`Family.addsNote_member_succ`);
  members with positive counts have the same source value pools (`Family.sources_member_eq`), their
  spend counts and input totals agree (`Family.countsAgree_member`), and their input totals sum to
  at most `MAX_MONEY` when the eligible notes and the transparent outputs that every candidate of
  the attempt spends are worth at most `MAX_MONEY` in all
  (`Family.sumClasses_totals_member_le_maxMoney`);
* two families with the same last value pool, the same earlier notes outside the last value
  pool, and the same first `a` notes of their lists have the same member with the count `a`
  (`Family.member_eq_of_take_eq`, `Family.member_eq_of_earlier_eq_off_last`,
  `Family.member_eq_of_order_eq_take`);
* a property of candidates that one more note of the list keeps holds for the members with greater
  counts (`Family.candidate_of_le`). In a lower-bound mode, under a fee rule, a sufficient member
  stays sufficient with a greater count (`Family.sufficient_member_of_le`);
* for one change mode: when the floor of the eligible notes is the floor of the fee rule, the
  eligible notes and the transparent outputs that every candidate of the attempt spends are worth at
  most `MAX_MONEY` in all, the change mode is a lower-bound mode for the members, and some member
  with a positive count is sufficient in it, the checked mode fee in that change mode of every
  member is present (`Family.modeFeeUnder?_isSome_member`);
* a member whose layout is within the limits stays within the limits with a smaller count
  (`Family.withinLimits_member_of_le`);
* the evaluation of a member is `balanceInModeUnder` on its inputs (`Family.evaluate`), and the
  probe of a member is a result of the evaluation and the test of the change threshold
  (`Family.meetsThreshold`, `Family.probe`); each of them is the function of the candidate of
  the member (`Candidate.evaluate`, `Candidate.meetsThreshold`, `Candidate.probe`, module
  `ModeFeeBalance`); under a fee rule, the probe returns `true` exactly when the member is
  sufficient (`Family.probe_eq_true_iff`).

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
first `a` notes of `F.order` in `F.last`: `Fun.update F.earlier.notes F.last (F.order.take a)`.
For the count 0, the selection holds no note in `F.last`. For a count greater than the length of
the list, the selection holds every note of the list in `F.last`. -/
def member (F : Family e) (a : Nat) : Selection e :=
  { notes := Fun.update F.earlier.notes F.last (F.order.take a)
    distinctPositions := fun x => by
      by_cases hx : x = F.last
      · rw [hx, Fun.update_self]
        exact Note.DistinctPositions.sublist (List.take_sublist a F.order) F.distinctPositions
      · rw [Fun.update_of_ne hx]
        exact F.earlier.distinctPositions x
    mem_eligible := fun x note h => by
      by_cases hx : x = F.last
      · rw [hx, Fun.update_self] at h
        rw [hx]
        exact F.mem_eligible note (List.mem_of_mem_take h)
      · rw [Fun.update_of_ne hx] at h
        exact F.earlier.mem_eligible x note h }

/-- The member with the count `a` holds the first `a` notes of the list in the last value
pool. -/
theorem member_notes_last (F : Family e) (a : Nat) : (F.member a).notes F.last = F.order.take a :=
  Fun.update_self _ _ _

/-- The member with the count `a` holds the notes of `F.earlier` in every value pool other than
the last value pool. -/
theorem member_notes_of_ne (F : Family e) (a : Nat) {y : Pool} (hy : y ≠ F.last) :
    (F.member a).notes y = F.earlier.notes y :=
  Fun.update_of_ne hy _ _

/-- The candidate of the member with the count `a` is the candidate of the notes
`Fun.update F.earlier.notes F.last (F.order.take a)`. -/
theorem member_candidate (F : Family e) (a : Nat) :
    (F.member a).candidate =
      Candidate.ofNotes (Fun.update F.earlier.notes F.last (F.order.take a)) e.outputs :=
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
      exact Nat.le_refl _) _ k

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
`F.order[a].value`: `Candidate.AddsInput` holds for the value pool `F.last` and that value. -/
theorem addsNote_member_succ (F : Family e) {a : Nat} (ha : a < F.order.length) :
    (F.member a).candidate.AddsInput (F.member (a + 1)).candidate (.notes F.last)
      F.order[a].value :=
  Candidate.addsNote_ofNotes_update_take_succ F.earlier.notes e.outputs F.last ha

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

/-- Let the eligible notes and the transparent outputs that every candidate of the attempt spends be
worth at most `MAX_MONEY` in all. Then the input totals of every member sum to at most `MAX_MONEY`.
-/
theorem sumClasses_totals_member_le_maxMoney (F : Family e) (hrange : e.totalValue ≤ MAX_MONEY)
    (a : Nat) : sumClasses (F.member a).candidate.totals ≤ MAX_MONEY :=
  Selection.sumClasses_totals_le_maxMoney hrange _

/-! ## "Sufficient" with a greater count, and "within the limits" with a smaller count -/

/-- A property of the candidates of the members, with a greater count. Let `a ≤ b`, and let `P` be a
property of candidates. For every count `k` from `a` on that is less than the length of the list,
let `P` hold for the member with the count `k + 1` when it holds for the member with the count `k`.
If `P` holds for the member with the count `a`, then it holds for the member with the count `b`. The
count `b` can exceed the length of the list: the members from that length on have one candidate. -/
theorem candidate_of_le {F : Family e} {P : Candidate → Prop} {a b : Nat}
    (hstep : ∀ k, a ≤ k → k < F.order.length →
      P (F.member k).candidate → P (F.member (k + 1)).candidate)
    (hab : a ≤ b) (h : P (F.member a).candidate) : P (F.member b).candidate := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hab
  induction d with
  | zero => exact h
  | succ d ih =>
    have hprev := ih (Nat.le_add_right a d)
    by_cases hk : a + d < F.order.length
    · exact hstep (a + d) (Nat.le_add_right a d) hk hprev
    · rw [← Nat.add_assoc, F.member_succ_candidate_of_length_le (by omega)]
      exact hprev

/-- A sufficient member stays sufficient with a greater count, in a lower-bound mode.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule`. The eligible notes and the transparent outputs that every candidate of the attempt spends
are worth at most `MAX_MONEY` in all. The change mode `m` is a lower-bound mode for the member with
the count `a`, and `1 ≤ a ≤ b`.

Conclusion: if the member with the count `a` is sufficient in `m`, then the member with the
count `b` is sufficient in `m`. -/
theorem sufficient_member_of_le {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {a b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member a).candidate m) (ha : 1 ≤ a) (hab : a ≤ b)
    (h : Sufficient ctx (F.member a).candidate m) : Sufficient ctx (F.member b).candidate m :=
  candidate_of_le (P := fun c => Sufficient ctx c m) (fun k hak hk hprev =>
    sufficient_of_addNote hfee (F.countsAgree_member k)
      ((F.lowerBoundMode_member_iff (b := k) ha (by omega) ctx m).mp hlb)
      (F.addsNote_member_succ hk) (F.counts_member_last_pos (by omega) (by omega))
      (Nat.le_of_lt (F.floor_lt_value_getElem hk))
      (F.sumClasses_totals_member_le_maxMoney hrange (k + 1)) hprev) hab h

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
`rule`, and the eligible notes and the transparent outputs that every candidate of the attempt
spends are worth at most `MAX_MONEY` in all. The change mode `m` is a lower-bound mode for the
member with the count 1. The member with a count `b` with `1 ≤ b` is sufficient in `m`.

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

/-- The probe of the binary search for a family, for a change mode with a change output: the
predicate of the search for a sufficient member. The arguments are those of `Family.evaluate`.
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

end Family

end InputSelection
