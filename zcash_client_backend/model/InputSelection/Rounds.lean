import InputSelection.Attempts

/-!
# The attempts of a search, in their order

This module defines the conditions under which the wallet makes an attempt
(`SearchContext.AttemptOf`), and the list of the attempts of a search in the order in which the
wallet makes them (`SearchContext.attempts`), computed from the note lists of the search and the
fixed context alone.

For each group of lock classes of the policy (`LockedInputPolicy.attemptLocks`), in order, the
wallet takes the value pools with queries that have an eligible note in the lock classes of the
group. The wallet knows these value pools from the oldest-first lists: the count
`SearchLists.eligibleCount` is positive (`SearchContext.eligiblePools`). The group has first the
attempt in the value pool of the payments, when every payout of the request is a payment in one
value pool and that value pool is one of those value pools. It has then the attempts whose source
value pools are the first one, the first two, and so on, of those value pools in the pool order.
The wallet makes no attempt for which the change strategy lists no change mode, and makes every
other attempt of the group.

The module holds these theorems:

* an attempt is in the list exactly when it satisfies the conditions for the value pools that
  the wallet computes from the lists (`SearchContext.mem_attempts_iff`);
* the rule context of an attempt is the rule context of its kind
  (`SearchContext.attemptContext_eq`), and the list does not depend on the dust action
  (`SearchContext.attempts_withDustAction`).

The order of the attempts is in the module `RoundOrder`. The facts about each attempt of the list,
and the value pools of each group from the view of the wallet, are in the module `AttemptFacts`. No
definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The conditions for an attempt and the list of the attempts -/

namespace SearchContext

/-- The context of rules V0 to V3 of an attempt. The argument `sc` is the fixed context, and `a`
is the attempt. The result is the rule context for the kind of `a`:
`sc.ruleContext a.kind`. -/
abbrev attemptContext (sc : SearchContext) (a : Attempt) : RuleContext :=
  sc.ruleContext a.kind

/-- The rule context of an attempt is the rule context of its kind. -/
theorem attemptContext_eq (sc : SearchContext) (a : Attempt) :
    sc.attemptContext a = sc.ruleContext a.kind :=
  rfl

/-- The change strategy lists a change mode for an attempt. The argument `sc` is the fixed
context, and `a` is the attempt. The result is `true` when the list
`sc.listedModes a.kind a.sourceSummary` is not empty. -/
def hasChangeMode (sc : SearchContext) (a : Attempt) : Bool :=
  !(sc.listedModes a.kind a.sourceSummary).isEmpty

/-- `sc.hasChangeMode a` is `true` exactly when the change strategy lists a change mode for the kind
and the source summary of `a`. -/
theorem hasChangeMode_eq_true_iff (sc : SearchContext) (a : Attempt) :
    sc.hasChangeMode a = true ↔ sc.listedModes a.kind a.sourceSummary ≠ [] := by
  rw [hasChangeMode, Bool.not_eq_true', List.isEmpty_eq_false_iff]

/-- The attempts of one group, in the order in which the wallet makes them. The argument `sc` is
the fixed context, `pools` is the set of the value pools with queries that have an eligible note
in the lock classes of the group, and `L` is the lock classes of the group. The result is the
attempt in the value pool of the payments (`Attempt.paymentPool?`), followed by the attempts with
the kind `general` (`Attempt.generalAttempts`), without the attempts for which the change strategy
lists no change mode. -/
def group (sc : SearchContext) (pools : PoolSet) (L : AttemptLocks) : List Attempt :=
  ((Attempt.paymentPool? sc.payouts pools L).toList ++ Attempt.generalAttempts pools L).filter
    sc.hasChangeMode

/-- The attempts of a search for given value pools of each group. The argument `sc` is the fixed
context. For the lock classes `L` of a group, `pools L` is the set of the value pools with queries
that have an eligible note in `L`. The result is the attempts of each group of
`sc.policy.attemptLocks`, group after group in that order (`SearchContext.group`). -/
def attemptsFrom (sc : SearchContext) (pools : AttemptLocks → PoolSet) : List Attempt :=
  sc.policy.attemptLocks.flatMap fun L => sc.group (pools L) L

/-- The value pools with queries that have an eligible note in the lock classes `L`, from the note
lists of a search. The argument `sc` is the fixed context, `lists` is the note lists, and `L` is
the lock classes. The value pool `x` is in the result when `x` has queries and the count
`lists.eligibleCount L x` is positive. -/
def eligiblePools (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) : PoolSet :=
  fun x => sc.queried x && decide (0 < lists.eligibleCount L x)

/-- The attempts of a search, in the order in which the wallet makes them. The argument `sc` is
the fixed context, and `lists` is the note lists of the search. The result is
`sc.attemptsFrom (sc.eligiblePools lists)`. The wallet computes it from the lists and the fixed
context alone. -/
def attempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.attemptsFrom (sc.eligiblePools lists)

/-- The conditions under which the wallet makes an attempt. The argument `sc` is the fixed
context. For the lock classes `L` of a group, `pools L` is the set of the value pools with queries
that have an eligible note in `L`. An attempt satisfies the conditions in two cases.

* The attempt in the value pool `x` of the payments: the lock classes `L` are those of a group of
  the policy, every payout of the request is a payment in `x`, `x` is in `pools L`, the change
  strategy lists a change mode for the kind `paymentPool` and the only source value pool `x`, and
  the attempt has the source value pools `PoolSet.single x`.
* An attempt with the kind `general`: the lock classes `L` are those of a group of the policy,
  `k` is a number from 1 to the number of value pools of `pools L`, the change strategy lists a
  change mode for the kind `general` and the first `k` value pools of `pools L`, and the attempt
  has those `k` value pools as its source value pools. -/
inductive AttemptOf (sc : SearchContext) (pools : AttemptLocks → PoolSet) : Attempt → Prop where
  /-- The attempt in the value pool `x` of the payments. -/
  | paymentPool {x : Pool} {L : AttemptLocks} (hL : L ∈ sc.policy.attemptLocks)
      (hpay : sc.payouts.InOnePool x) (hx : pools L x = true)
      (hlisted : sc.changeModes .paymentPool (PoolSet.single x) ≠ []) :
      AttemptOf sc pools { sources := PoolSet.single x, locks := L, kind := .paymentPool }
  /-- The attempt with the kind `general` and the first `k` value pools of `pools L` as its
  source value pools. -/
  | general {k : Nat} {L : AttemptLocks} (hL : L ∈ sc.policy.attemptLocks) (hk : 1 ≤ k)
      (hle : k ≤ (pools L).card)
      (hlisted : sc.changeModes .general ((pools L).firstPools k) ≠ []) :
      AttemptOf sc pools { sources := (pools L).firstPools k, locks := L, kind := .general }

/-! ## Membership -/

/-- Every attempt of `sc.group pools L` has the lock classes `L`. -/
theorem locks_of_mem_group {sc : SearchContext} {pools : PoolSet} {L : AttemptLocks}
    {a : Attempt} (h : a ∈ sc.group pools L) : a.locks = L := by
  rw [group, List.mem_filter, List.mem_append] at h
  obtain ⟨hmem, _⟩ := h
  cases hmem with
  | inl hpp =>
    obtain ⟨_, _, _, rfl⟩ := (Attempt.mem_toList_paymentPool?_iff _ pools L a).mp hpp
    rfl
  | inr hg =>
    obtain ⟨_, _, _, rfl⟩ := (Attempt.mem_generalAttempts_iff pools L a).mp hg
    rfl

/-- An attempt is in `sc.attemptsFrom pools` exactly when it satisfies the conditions
`sc.AttemptOf pools`. -/
theorem mem_attemptsFrom_iff (sc : SearchContext) (pools : AttemptLocks → PoolSet)
    (a : Attempt) : a ∈ sc.attemptsFrom pools ↔ sc.AttemptOf pools a := by
  rw [attemptsFrom, List.mem_flatMap]
  constructor
  · intro ⟨L, hL, ha⟩
    rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff] at ha
    obtain ⟨hmem, hlisted⟩ := ha
    cases hmem with
    | inl hpp =>
      obtain ⟨x, hpay, hx, rfl⟩ :=
        (Attempt.mem_toList_paymentPool?_iff sc.payouts (pools L) L a).mp hpp
      exact .paymentPool hL hpay hx hlisted
    | inr hg =>
      obtain ⟨k, hk1, hk2, rfl⟩ := (Attempt.mem_generalAttempts_iff (pools L) L a).mp hg
      exact .general hL hk1 hk2 hlisted
  · intro h
    cases h with
    | @paymentPool x L hL hpay hx hlisted =>
      refine ⟨L, hL, ?_⟩
      rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff]
      exact ⟨Or.inl ((Attempt.mem_toList_paymentPool?_iff _ _ _ _).mpr ⟨x, hpay, hx, rfl⟩),
        hlisted⟩
    | @general k L hL hk1 hk2 hlisted =>
      refine ⟨L, hL, ?_⟩
      rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff]
      exact ⟨Or.inr ((Attempt.mem_generalAttempts_iff _ _ _).mpr ⟨k, hk1, hk2, rfl⟩), hlisted⟩

/-- An attempt is in the list of the attempts of a search exactly when it satisfies the
conditions for the value pools that the wallet computes from the lists:
`sc.AttemptOf (sc.eligiblePools lists)`. -/
theorem mem_attempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.eligiblePools lists) a :=
  sc.mem_attemptsFrom_iff _ a

/-- The attempts do not depend on the dust action: the list of the attempts for
`sc.withDustAction action` is the list for `sc`, for the same note lists. -/
theorem attempts_withDustAction (sc : SearchContext) (action : DustAction)
    (lists : SearchLists) : (sc.withDustAction action).attempts lists = sc.attempts lists :=
  rfl

end SearchContext

end InputSelection
