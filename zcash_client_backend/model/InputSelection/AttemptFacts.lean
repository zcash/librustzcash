import InputSelection.RoundOrder
import InputSelection.OutputRange

/-!
# The facts about each attempt of a search

This module defines the value pools of each group from the view of the wallet
(`SearchContext.viewPools`), and holds the facts about each attempt of the list
`SearchContext.attempts`.

* Each attempt of the list is well formed. An ordinary attempt has the lock classes and the outputs
  of a round of its group (`SearchContext.exists_round_of_mem_ordinaryAttempts`). Each attempt has a
  source value pool, or a transparent output that every candidate of the attempt spends
  (`SearchContext.exists_source_or_outputs_ne_nil_of_mem_attempts`). Each source value pool has
  queries and a positive count of eligible notes in the lock classes of the attempt. Its lock
  classes are those of a group of the policy, and its outputs are a set of transparent outputs of
  that group (`SearchContext.isOutputSet_of_mem_attempts`). The change strategy lists a change mode
  for it.
* For lists that agree with the view, the ordinary attempts of each group are those for the value
  pools from the view, `sc.viewPools v`
  (`SearchContext.ordinaryAttempts_eq_attemptsFrom_viewPools`). So an attempt is in the list exactly
  when it satisfies the conditions for those value pools or is a further attempt
  (`SearchContext.mem_attempts_iff_of_agreesWith`). Every source value pool of an attempt of the
  list has an eligible note of the attempt in the view, and a selection with a note in each source
  value pool has the source value pools of the attempt
  (`SearchContext.attemptNotes_ne_nil_of_mem_attempts`,
  `SearchContext.exists_selection_of_mem_attempts`).
* For lists that agree with the view and pass the test of the range, the eligible notes of an
  attempt of the list and the transparent outputs that every candidate of the attempt spends are
  worth at most `MAX_MONEY` in all (`SearchContext.totalValue_le_of_mem_attempts`), and the least
  count that the wallet computes from the lists is within the limits under the hypotheses of
  `WalletView.valueLeastCount_cap_of_agreeOn` that do not follow from the fixed context
  (`SearchContext.valueLeastCount_cap_of_mem_attempts`). A candidate with the source value pools of
  the attempt has usable sources (`SearchContext.sourcesUsable_of_mem_attempts`). For a candidate
  with the source summary of the attempt, rule V3 holds exactly when the change strategy lists the
  change mode without a split (`ChangeMode.withoutSplit`,
  `SearchContext.ruleV3_attemptContext_iff`). For a change mode that is not a split, rule V3 holds
  exactly when the change strategy lists that change mode
  (`SearchContext.ruleV3_attemptContext_iff_mem`).
* A value pool with the cap 0 is a source value pool of no attempt of the list, and is not the
  value pool of an attempt of the kind `paymentPool`
  (`SearchContext.sources_eq_false_of_cap_eq_zero`,
  `SearchContext.kind_eq_general_of_cap_eq_zero`).
* Under the guarantees of the fixed context, all listed shielded change of the attempt in the value
  pool of the payments goes to that value pool, when the account can receive change there
  (`SearchContext.changePool_of_mem_attempts_of_paymentPool`). When the account cannot, the attempt
  has the change modes of the attempt of the kind `general` with the same source value pools, and
  its shielded change goes to another value pool
  (`SearchContext.changeModes_of_mem_attempts_of_paymentPool`).
* Under the guarantees of the fixed context, the value pool of the payments is open for the attempt
  of the kind `paymentPool` (`SearchContext.closures_eq_notClosed_of_mem_attempts_of_paymentPool`).
  Rule V2 holds in that attempt for every candidate with its source value pools, in every change
  mode for which rule V3 holds (`SearchContext.ruleV2_of_mem_attempts_of_paymentPool`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {pools : AttemptLocks → PoolSet} {rs : List Round}
  {lists : SearchLists}
  {v : WalletView} {a : Attempt}

/-! ## The conditions for an attempt -/

/-- An attempt that satisfies the conditions for a list of rounds has the lock classes and the
outputs of a round of the list. -/
theorem AttemptOf.exists_round (h : sc.AttemptOf pools rs a) :
    ∃ r ∈ rs, a.locks = r.locks ∧ a.outputs = r.outputs := by
  cases h with
  | outputsAlone hr _ _ => exact ⟨_, hr, rfl, rfl⟩
  | paymentPool hr _ houtputs _ _ _ => exact ⟨_, hr, rfl, houtputs.symm⟩
  | general hr _ _ _ _ => exact ⟨_, hr, rfl, rfl⟩

/-- For an attempt that satisfies the conditions, the change strategy lists a change mode. -/
theorem AttemptOf.listed (h : sc.AttemptOf pools rs a) :
    sc.listedModes a.kind a.sourceSummary ≠ [] := by
  cases h with
  | outputsAlone _ _ hlisted => exact hlisted
  | paymentPool _ _ _ _ _ hlisted => exact hlisted
  | general _ _ _ _ hlisted => exact hlisted

/-- Every source value pool of an attempt that satisfies the conditions is in the value pools of
its group: `pools a.locks x = true`. -/
theorem AttemptOf.pools_of_source (h : sc.AttemptOf pools rs a) {x : Pool}
    (hx : a.sources x = true) : pools a.locks x = true := by
  cases h with
  | outputsAlone _ _ _ => exact absurd hx Bool.false_ne_true
  | paymentPool _ _ _ _ hy _ =>
    rw [(PoolSet.single_eq_true_iff _ x).mp hx]
    exact hy
  | general _ _ _ _ _ => exact PoolSet.eq_true_of_firstPools hx

/-- An attempt that satisfies the conditions has a source value pool, or a transparent output that
every candidate of the attempt spends. -/
theorem AttemptOf.exists_source_or_outputs_ne_nil (h : sc.AttemptOf pools rs a) :
    (∃ x, a.sources x = true) ∨ a.outputs ≠ [] := by
  cases h with
  | outputsAlone _ houtputs _ => exact .inr houtputs
  | @paymentPool x _ _ _ _ _ _ _ => exact .inl ⟨x, PoolSet.single_self x⟩
  | @general k r _ _ hk hle _ =>
    refine .inl (PoolSet.exists_of_card_pos ?_)
    show 0 < ((pools r.locks).firstPools k).card
    rw [PoolSet.card_firstPools]
    omega

/-- An attempt with the kind `general` and a source value pool that satisfies the conditions has the
first `k` value pools of its group as its source value pools, for some `k` from 1 to the number of
value pools of its group. -/
theorem AttemptOf.sources_eq_firstPools (h : sc.AttemptOf pools rs a) (hk : a.kind = .general)
    (hsome : ∃ x, a.sources x = true) :
    ∃ k, 1 ≤ k ∧ k ≤ (pools a.locks).card ∧ a.sources = (pools a.locks).firstPools k := by
  cases h with
  | outputsAlone _ _ _ =>
    obtain ⟨_, hx⟩ := hsome
    exact absurd hx Bool.false_ne_true
  | paymentPool _ _ _ _ _ _ => nomatch hk
  | @general k _ _ _ hk1 hle _ => exact ⟨k, hk1, hle, rfl⟩

/-- An attempt with the kind `paymentPool` that satisfies the conditions has one source value
pool `x`: every payout of the request is a payment in `x`, and `x` is in the value pools of its
group. The attempt has no transparent output. -/
theorem AttemptOf.sources_eq_single (h : sc.AttemptOf pools rs a) (hk : a.kind = .paymentPool) :
    ∃ x, sc.payouts.InOnePool x ∧ pools a.locks x = true ∧ a.sources = PoolSet.single x ∧
      a.outputs = [] := by
  cases h with
  | outputsAlone _ _ _ => nomatch hk
  | @paymentPool x _ _ _ _ hpay hx _ => exact ⟨x, hpay, hx, rfl, rfl⟩
  | general _ _ _ _ _ => nomatch hk

/-! ## Each attempt of the list is well formed -/

/-- The value pool `x` is in `sc.eligiblePools lists L` exactly when `x` has queries and the
count `lists.eligibleCount L x` is positive. -/
theorem eligiblePools_eq_true_iff (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (x : Pool) :
    sc.eligiblePools lists L x = true ↔ sc.queried x = true ∧ 0 < lists.eligibleCount L x := by
  show (sc.queried x && decide (0 < lists.eligibleCount L x)) = true ↔ _
  rw [Bool.and_eq_true, decide_eq_true_iff]

/-- An ordinary attempt of a group has the lock classes and the outputs of a round of the group. -/
theorem exists_round_of_mem_ordinaryAttempts {L : AttemptLocks}
    (ha : a ∈ sc.ordinaryAttempts lists L) :
    ∃ r ∈ sc.groupRounds lists L, a.locks = r.locks ∧ a.outputs = r.outputs :=
  ((sc.mem_attemptsFrom_iff _ _ a).mp ha).exists_round

/-- The lock classes of an attempt of the list are those of a group of the policy. -/
theorem locks_mem_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    a.locks ∈ sc.policy.attemptLocks := by
  obtain ⟨L, hL, hord | hfur⟩ := (sc.mem_attempts_iff_group lists a).mp ha
  · exact (locks_of_mem_ordinaryAttempts hord).symm ▸ hL
  · exact (of_mem_furtherAttempts hfur).1.symm ▸ hL

/-- The transparent outputs that every candidate of an attempt of the list spends are a set of
transparent outputs of the group of the attempt. So each of them has a source class and is worth
more than the floor of its class (`SearchContext.IsOutputSet.of_mem`), and their input bytes are
within the byte budget. -/
theorem isOutputSet_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    sc.IsOutputSet lists a.locks a.outputs := by
  rcases (sc.mem_attempts_iff lists a).mp ha with h | ⟨_, _, hfur⟩
  · obtain ⟨r, hr, hlocks, houtputs⟩ := h.exists_round
    rw [hlocks, houtputs]
    exact (of_mem_rounds hr).2
  · rw [(of_mem_furtherAttempts hfur).2.2]
    exact sc.isOutputSet_nil lists a.locks

/-- The change strategy lists a change mode for each attempt of the list. -/
theorem changeModes_ne_nil_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    sc.listedModes a.kind a.sourceSummary ≠ [] :=
  ((sc.mem_attempts_iff lists a).mp ha).elim AttemptOf.listed fun ⟨_, _, h⟩ =>
    listedModes_ne_nil_of_mem_furtherAttempts h

/-- Each attempt of the list has a source value pool, or a transparent output that every candidate
of the attempt spends. -/
theorem exists_source_or_outputs_ne_nil_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    (∃ x, a.sources x = true) ∨ a.outputs ≠ [] := by
  rcases (sc.mem_attempts_iff lists a).mp ha with h | ⟨L, _, hfur⟩
  · exact h.exists_source_or_outputs_ne_nil
  · obtain ⟨x, _, rfl⟩ := (sc.mem_furtherAttempts_iff lists L a).mp hfur
    exact .inl ⟨x, PoolSet.single_self x⟩

/-- Every source value pool of an attempt of the list is a value pool of its group:
`sc.eligiblePools lists a.locks` holds it. -/
theorem eligiblePools_of_mem_attempts (ha : a ∈ sc.attempts lists) {x : Pool}
    (hx : a.sources x = true) : sc.eligiblePools lists a.locks x = true := by
  rcases (sc.mem_attempts_iff lists a).mp ha with h | ⟨L, _, hfur⟩
  · exact h.pools_of_source hx
  · obtain ⟨y, hy, rfl⟩ := (sc.mem_furtherAttempts_iff lists L a).mp hfur
    rw [(PoolSet.single_eq_true_iff y x).mp hx]
    exact hy.eligible

/-- Every source value pool of an attempt of the list has queries. -/
theorem queried_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    ∀ x, a.sources x = true → sc.queried x = true := fun x hx => by
  obtain ⟨hq, _⟩ := (sc.eligiblePools_eq_true_iff lists a.locks x).mp
    (eligiblePools_of_mem_attempts ha hx)
  exact hq

/-- Every source value pool of an attempt of the list has a positive count of eligible notes in
the lock classes of the attempt. -/
theorem eligibleCount_pos_of_mem_attempts (ha : a ∈ sc.attempts lists) :
    ∀ x, a.sources x = true → 0 < lists.eligibleCount a.locks x := fun x hx => by
  obtain ⟨_, hpos⟩ := (sc.eligiblePools_eq_true_iff lists a.locks x).mp
    (eligiblePools_of_mem_attempts ha hx)
  exact hpos

/-- An attempt of the list with the kind `general` and a source value pool is a further attempt of
its group, or has the first `k` value pools of `sc.eligiblePools lists a.locks` as its source value
pools, for some `k` from 1 to the number of those value pools. -/
theorem sources_eq_firstPools_of_mem_attempts (ha : a ∈ sc.attempts lists)
    (hk : a.kind = .general) (hsome : ∃ x, a.sources x = true) :
    a ∈ sc.furtherAttempts lists a.locks ∨
      ∃ k, 1 ≤ k ∧ k ≤ (sc.eligiblePools lists a.locks).card ∧
        a.sources = (sc.eligiblePools lists a.locks).firstPools k :=
  ((sc.mem_attempts_iff lists a).mp ha).elim (fun h => .inr (h.sources_eq_firstPools hk hsome))
    fun ⟨_, _, h⟩ => .inl ((of_mem_furtherAttempts h).1.symm ▸ h)

/-- An attempt of the list with the kind `paymentPool` has one source value pool `x`: every
payout of the request is a payment in `x`, and `x` has queries and an eligible note in the lock
classes of the attempt by the lists. No candidate of the attempt spends a transparent output. -/
theorem sources_eq_single_of_mem_attempts (ha : a ∈ sc.attempts lists)
    (hk : a.kind = .paymentPool) :
    ∃ x, sc.payouts.InOnePool x ∧ sc.eligiblePools lists a.locks x = true ∧
      a.sources = PoolSet.single x ∧ a.outputs = [] := by
  rcases (sc.mem_attempts_iff lists a).mp ha with h | ⟨_, _, hfur⟩
  · exact h.sources_eq_single hk
  · rw [(of_mem_furtherAttempts hfur).2.1] at hk
    nomatch hk

/-- Under a policy that admits no locked note, the list has one group: every attempt has the
preferred lock class of the policy alone. -/
theorem locks_of_mem_attempts_of_not_admitsLocked (ha : a ∈ sc.attempts lists)
    (hp : sc.policy.admitsLocked = false) :
    a.locks = { preferred := sc.policy.preferred, both := false } := by
  obtain ⟨hpref, hboth⟩ :=
    (sc.policy.mem_attemptLocks_iff a.locks).mp (locks_mem_of_mem_attempts ha)
  refine AttemptLocks.ext hpref (Bool.eq_false_iff.mpr fun hb => ?_)
  rw [hboth hb] at hp
  nomatch hp

/-! ## Lists that agree with the view -/

/-- The value pools with queries that have an eligible note in the lock classes `L`, from the
view of the wallet. The argument `sc` is the fixed context, `v` is the view, and `L` is the lock
classes. The value pool `x` is in the result when `x` has queries and `x` has an eligible note of
`L` over the floor of the fee rule: `(v x).eligibleFor L sc.feeRule.floor` is not empty. -/
def viewPools (sc : SearchContext) (v : WalletView) (L : AttemptLocks) : PoolSet :=
  fun x => sc.queried x && decide (0 < ((v x).eligibleFor L sc.feeRule.floor).length)

/-- The value pool `x` is in `sc.viewPools v L` exactly when `x` has queries and has an eligible
note of `L` over the floor of the fee rule in the view. -/
theorem viewPools_eq_true_iff (sc : SearchContext) (v : WalletView) (L : AttemptLocks)
    (x : Pool) :
    sc.viewPools v L x = true ↔
      sc.queried x = true ∧ 0 < ((v x).eligibleFor L sc.feeRule.floor).length := by
  show (sc.queried x && decide (0 < ((v x).eligibleFor L sc.feeRule.floor).length)) = true ↔ _
  rw [Bool.and_eq_true, decide_eq_true_iff]

/-- For lists that agree with the view, and the lock classes `L` of a group of the policy, the
value pools that the wallet computes from the lists are the value pools from the view,
`sc.viewPools v L`. -/
theorem eligiblePools_eq_viewPools (hagree : lists.AgreesWith v sc.params) {L : AttemptLocks}
    (hL : L ∈ sc.policy.attemptLocks) : sc.eligiblePools lists L = sc.viewPools v L := by
  funext x
  show (sc.queried x && decide (0 < lists.eligibleCount L x)) =
    (sc.queried x && decide (0 < ((v x).eligibleFor L sc.feeRule.floor).length))
  cases hq : sc.queried x with
  | false => rfl
  | true =>
    have hcount := WalletView.eligibleCount_of_agreeOn (U := sc.queried) hagree
      (fun _ hy => hy) hL hq
    rw [WalletView.attemptEligible_notes, WalletView.attemptNotes_of_source hq] at hcount
    rw [hcount]
    rfl

/-- For lists that agree with the view, the ordinary attempts of a group of the policy are those for
the value pools from the view: `sc.attemptsFrom (sc.viewPools v) (sc.groupRounds lists L)`. -/
theorem ordinaryAttempts_eq_attemptsFrom_viewPools (hagree : lists.AgreesWith v sc.params)
    {L : AttemptLocks} (hL : L ∈ sc.policy.attemptLocks) :
    sc.ordinaryAttempts lists L = sc.attemptsFrom (sc.viewPools v) (sc.groupRounds lists L) := by
  rw [ordinaryAttempts, attemptsFrom, attemptsFrom, List.flatMap_def, List.flatMap_def,
    List.map_congr_left fun r hr => by
      rw [eligiblePools_eq_viewPools hagree (((sc.mem_groupRounds_iff lists L r).mp hr).1 ▸ hL)]]

/-- Completeness of the list of the attempts. For lists that agree with the view, an attempt is in
the list exactly when one of two cases holds. In the first, it satisfies the conditions for the
value pools from the view: `sc.AttemptOf (sc.viewPools v) (sc.rounds lists)`. In the second, it is a
further attempt of a group of the policy. The value pools and the ordinary attempts in the
conditions of a further attempt (`SearchContext.FurtherPool`) are those of the view too
(`SearchContext.eligiblePools_eq_viewPools`,
`SearchContext.ordinaryAttempts_eq_attemptsFrom_viewPools`). -/
theorem mem_attempts_iff_of_agreesWith (hagree : lists.AgreesWith v sc.params) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.viewPools v) (sc.rounds lists) a ∨
      ∃ L ∈ sc.policy.attemptLocks, a ∈ sc.furtherAttempts lists L := by
  rw [mem_attempts_iff_group, ← sc.mem_attemptsFrom_iff, attemptsFrom, rounds, List.flatMap_assoc,
    List.mem_flatMap, ← exists_or]
  refine exists_congr fun L => ?_
  rw [← and_or_left]
  refine and_congr_right fun hL => ?_
  rw [ordinaryAttempts_eq_attemptsFrom_viewPools hagree hL]
  rfl

/-- For lists that agree with the view, every source value pool of an attempt of the list has an
eligible note of the attempt in the view. -/
theorem attemptNotes_ne_nil_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) {x : Pool} (hx : a.sources x = true) :
    (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes x ≠ [] := by
  obtain ⟨_, hpos⟩ := (sc.viewPools_eq_true_iff v a.locks x).mp
    (eligiblePools_eq_viewPools hagree (locks_mem_of_mem_attempts ha) ▸
      eligiblePools_of_mem_attempts ha hx)
  rw [WalletView.attemptEligible_notes, WalletView.attemptNotes_of_source hx]
  exact List.ne_nil_of_length_pos hpos

/-- For lists that agree with the view, each attempt of the list has a selection of its eligible
notes with a note in each source value pool. The source value pools of the candidate of every such
selection are the source value pools of the attempt. -/
theorem exists_selection_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) :
    ∃ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
      (∀ x, a.sources x = true → s.notes x ≠ []) ∧ s.candidate.sources = a.sources := by
  have hne : ∀ x, a.sources x = true →
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).allNotes.notes x ≠ [] :=
    fun _ hx => sc.attemptNotes_ne_nil_of_mem_attempts hagree ha hx
  exact ⟨_, hne, Selection.sources_candidate_eq_of_ne_nil hne⟩

/-! ## The bound on the total value and the least count, for an attempt of the list -/

/-- For lists that agree with the view and pass the test of the range, the eligible notes of each
attempt of the list and the transparent outputs that every candidate of the attempt spends are worth
at most `MAX_MONEY` in all. -/
theorem totalValue_le_of_mem_attempts (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists) :
    (v.attemptEligible sc.params.floor a.sources a.locks a.outputs).totalValue ≤ MAX_MONEY :=
  totalValue_le_of_passesRange hagree hpass (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) (isOutputSet_of_mem_attempts ha)

/-- The least count that the wallet computes from the lists, for an attempt of the list.

Hypotheses: the lists `lists` agree with the view and pass the test of the range; `a` is an
attempt of the list; the size estimate of the layout context of the fixed context satisfies
`LayoutContext.ValidEstimate`; and the selection `s` of the eligible notes of `a`, with the note
counts `Fun.update n x b` and `1 ≤ b`, is sufficient and within the limits in `m`, a lower-bound
mode for its candidate, in the rule context of `a`.

Conclusion: the conclusion of `WalletView.valueLeastCount_cap_of_agreeOn` for the parameters of
the call, the rule context of `a`, the layout context, the fee rule and the limits of the fixed
context. -/
theorem valueLeastCount_cap_of_mem_attempts {m : ChangeMode}
    {s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs)} {n : NoteCounts}
    {x : Pool} {b : Nat} (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hvalid : sc.layout.ValidEstimate) (hcounts : NoteCounts.ofNotes s.notes = Fun.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode (sc.attemptContext a) s.candidate m)
    (hsuff : Sufficient (sc.attemptContext a) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext a) m s.candidate.counts)) :
    ∃ c, lists.valueLeastCount sc.params a.sources a.locks a.outputs n x sc.layout sc.feeRule
        (sc.attemptContext a) m = some c ∧ c ≤ b ∧
      Sufficient (sc.attemptContext a)
        (lists.valueMember sc.params a.sources a.locks a.outputs n x c) m ∧
      sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m
        (lists.valueMember sc.params a.sources a.locks a.outputs n x c).counts) :=
  WalletView.valueLeastCount_cap_of_agreeOn hagree (sc.queried_of_mem_attempts ha)
    (sc.locks_mem_of_mem_attempts ha) sc.params_floor (sc.params_cap a.kind)
    (sc.ruleContext_hasModeFee a.kind) (sc.totalValue_le_of_mem_attempts hagree hpass ha)
    hvalid hcounts hb hlb hsuff hwithin

/-- A candidate with the source value pools of an attempt of the list has usable sources in the
rule context of the attempt. -/
theorem sourcesUsable_of_mem_attempts (ha : a ∈ sc.attempts lists) {c : Candidate}
    (hc : c.sources = a.sources) : (sc.attemptContext a).SourcesUsable c := by
  intro x hx
  have hs : a.sources x = true := by
    rw [← hc]
    exact (c.sources_eq_true_iff x).mpr hx
  obtain ⟨hu, _⟩ := (sc.queried_eq_true_iff x).mp (sc.queried_of_mem_attempts ha x hs)
  exact hu

/-- Rule V3 in the rule context of an attempt, for a candidate with the source summary of the
attempt, holds exactly when the change strategy lists, for the kind and the source summary of the
attempt, the change mode without a split (`ChangeMode.withoutSplit`). -/
theorem ruleV3_attemptContext_iff (sc : SearchContext) {a : Attempt} {c : Candidate}
    (hc : c.sourceSummary = a.sourceSummary) (m : ChangeMode) :
    RuleV3 (sc.attemptContext a) c m ↔ m.withoutSplit ∈ sc.listedModes a.kind a.sourceSummary := by
  unfold RuleV3
  rw [ruleContext_changeModes, hc]

/-- Rule V3 for a change mode that is not a split is membership. Let the candidate `c` have the
source summary of the attempt `a`, and let `m` not be a split. Then rule V3 holds for `c` and `m` in
the rule context of `a` exactly when `m` is in the list of the change strategy for the kind and the
source summary of `a`. -/
theorem ruleV3_attemptContext_iff_mem {c : Candidate}
    (hc : c.sourceSummary = a.sourceSummary) {m : ChangeMode} (hm : ¬ m.IsSplit) :
    RuleV3 (sc.attemptContext a) c m ↔ m ∈ sc.listedModes a.kind a.sourceSummary := by
  rw [ruleV3_iff_mem hm, ruleContext_changeModes, hc]

/-! ## A value pool with the cap 0 -/

/-- A value pool with the cap 0 is a source value pool of no attempt of the list. -/
theorem sources_eq_false_of_cap_eq_zero (ha : a ∈ sc.attempts lists) {x : Pool}
    (hcap : sc.cap x = 0) : a.sources x = false := by
  cases hx : a.sources x with
  | false => rfl
  | true =>
    obtain ⟨_, _, hge⟩ := (sc.queried_eq_true_iff x).mp (sc.queried_of_mem_attempts ha x hx)
    omega

/-- A value pool with the cap 0 is not the value pool of an attempt of the kind `paymentPool`.
If every payout of the request is a payment in `x` and the cap of `x` is 0, then every attempt of
the list has the kind `general`. -/
theorem kind_eq_general_of_cap_eq_zero (ha : a ∈ sc.attempts lists) {x : Pool}
    (hpay : sc.payouts.InOnePool x) (hcap : sc.cap x = 0) : a.kind = .general := by
  cases hk : a.kind with
  | general => rfl
  | paymentPool =>
    obtain ⟨y, hy, _, hsrc, _⟩ := sources_eq_single_of_mem_attempts ha hk
    have hfalse := sources_eq_false_of_cap_eq_zero ha hcap
    rw [hsrc, hpay.eq hy, PoolSet.single_self] at hfalse
    nomatch hfalse

/-! ## The attempt in the value pool of the payments under the guarantees -/

/-- Under the guarantees of the fixed context, the attempt of the list in the value pool of the
payments, when the account can receive change in its source value pools, has one source value pool
`x`, and all shielded change that the change strategy lists for it goes to `x`: if the change of a
listed change mode goes to the value pool `y`, then `y = x`. -/
theorem changePool_of_mem_attempts_of_paymentPool (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hk : a.kind = .paymentPool)
    (hrecv : ∀ x, a.sources x = true → sc.canReceiveChange x = true) :
    ∃ x, a.sources = PoolSet.single x ∧
      ∀ m ∈ sc.listedModes a.kind a.sourceSummary, ∀ y, changePool m.destination = some y →
        y = x := by
  obtain ⟨x, hpay, _, hsrc, houtputs⟩ := sources_eq_single_of_mem_attempts ha hk
  have hx : sc.canReceiveChange x = true := hrecv x (by rw [hsrc]; exact PoolSet.single_self x)
  refine ⟨x, hsrc, ?_⟩
  rw [hk, Attempt.sourceSummary_of_outputs_eq_nil houtputs, hsrc]
  exact hg.paymentPoolChange x hpay hx

/-- Under the guarantees of the fixed context, the attempt of the list in the value pool of the
payments, when the account cannot receive change in its source value pools, has the change modes of
the attempt of the kind `general` with the same source value pools. When the change of such a change
mode goes to a value pool, the account can receive change there, so that value pool is not a source
value pool of the attempt. With transparent change and without a change output, no change goes to a
value pool. -/
theorem changeModes_of_mem_attempts_of_paymentPool (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hk : a.kind = .paymentPool)
    (hnot : ∀ x, a.sources x = true → sc.canReceiveChange x = false) :
    sc.listedModes a.kind a.sourceSummary = sc.changeModes .general a.sources ∧
      ∀ m ∈ sc.listedModes a.kind a.sourceSummary, ∀ y, changePool m.destination = some y →
        sc.canReceiveChange y = true ∧ a.sources y = false := by
  obtain ⟨x, hpay, _, hsrc, houtputs⟩ := sources_eq_single_of_mem_attempts ha hk
  have hx : sc.canReceiveChange x = false := hnot x (by rw [hsrc]; exact PoolSet.single_self x)
  refine ⟨by
    rw [hk, Attempt.sourceSummary_of_outputs_eq_nil houtputs, hsrc]
    exact hg.paymentPoolFallback x hpay hx, fun m hm y hy => ?_⟩
  have hrecv : sc.canReceiveChange y = true :=
    (hg.rules a.kind).listedCanReceiveChange a.sourceSummary m
      (by rw [ruleContext_changeModes]; exact hm) y hy
  refine ⟨hrecv, ?_⟩
  cases hys : a.sources y with
  | false => rfl
  | true =>
    rw [hsrc, PoolSet.single_eq_true_iff] at hys
    rw [hys, hx] at hrecv
    nomatch hrecv

/-- Under the guarantees of the fixed context, the source value pool of the attempt in the value
pool of the payments is open. Let `a` be an attempt of the list with the kind `paymentPool`. If `x`
is a source value pool of `a`, then `sc.closures x = .notClosed`. -/
theorem closures_eq_notClosed_of_mem_attempts_of_paymentPool (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hk : a.kind = .paymentPool) {x : Pool}
    (hx : a.sources x = true) : sc.closures x = .notClosed := by
  obtain ⟨y, hpay, _, hsrc, _⟩ := sources_eq_single_of_mem_attempts ha hk
  rw [hsrc, PoolSet.single_eq_true_iff] at hx
  rw [hx]
  exact (hg.rules a.kind).closures_eq_notClosed hpay.paymentCount_pos

/-- Under the guarantees of the fixed context, rule V2 holds in the attempt in the value pool of the
payments. Let `a` be an attempt of the list with the kind `paymentPool`, let the candidate `c` have
the source value pools of `a`, and let rule V3 hold for `c` in the change mode `m`, in the rule
context of `a`. Then rule V2 holds, for every surplus `r`. The change mode `m` can have shielded
change in one or more outputs, transparent change, or no change output. -/
theorem ruleV2_of_mem_attempts_of_paymentPool (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) (hk : a.kind = .paymentPool) {c : Candidate}
    (hc : c.sources = a.sources) {m : ChangeMode} (hv3 : RuleV3 (sc.attemptContext a) c m)
    (r : Nat) : RuleV2 sc.closures c.counts c.totals sc.payouts m.destination r := by
  refine ruleV2_of_changePool_ne_firstStage (hg.rules a.kind) (sourcesUsable_of_mem_attempts ha hc)
    hv3 (fun y hy hfirst => ?_) r
  obtain ⟨m', hmem, hy'⟩ := ruleV3_listed hv3 hy
  have hs := (hg.rules a.kind).listedFirstStageSource c.sourceSummary m' hmem y hy' hfirst
  rw [Candidate.pools_sourceSummary, hc] at hs
  have hopen := closures_eq_notClosed_of_mem_attempts_of_paymentPool hg ha hk hs
  rw [ruleContext_closures, hopen] at hfirst
  nomatch hfirst

end SearchContext

end InputSelection
