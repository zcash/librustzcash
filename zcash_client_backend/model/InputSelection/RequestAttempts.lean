import InputSelection.FurtherAttempts

/-!
# The attempts of a request, in their order

This module defines the list of the attempts of a request in the order in which the wallet makes
them (`SearchContext.attempts`). The groups of lock classes of the policy come in the order of
`LockedInputPolicy.attemptLocks`. Each group has first its ordinary attempts
(`SearchContext.ordinaryAttempts`), which are those of its rounds, round after round, and then its
further attempts (`SearchContext.furtherAttempts`). The wallet computes the list from the lists of
the search and the fixed context alone.

The module holds these theorems:

* an attempt is in the list exactly when it is an ordinary or a further attempt of a group of the
  policy (`SearchContext.mem_attempts_iff_group`). An attempt is an ordinary attempt of some group
  of the policy exactly when it satisfies the conditions for the rounds of the request and the value
  pools that the wallet computes from the lists (`SearchContext.exists_mem_ordinaryAttempts_iff`),
  so an attempt is in the list exactly when it satisfies these conditions or is a further attempt of
  a group (`SearchContext.mem_attempts_iff`);
* an ordinary attempt has the lock classes of its group
  (`SearchContext.locks_of_mem_ordinaryAttempts`), and an attempt of the list with a transparent
  output is an ordinary attempt (`SearchContext.mem_ordinaryAttempts_of_outputs_ne_nil`);
* the list for a request without a source class, in which the ordinary attempts of each group are
  those of its one round (`SearchContext.attempts_of_no_sources`);
* the list does not depend on the dust action (`SearchContext.attempts_withDustAction`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The list of the attempts -/

/-- The attempts of a search, in the order in which the wallet makes them. The argument `sc` is the
fixed context, and `lists` is the lists of the search. For each group of `sc.policy.attemptLocks`,
group after group, the result has the ordinary attempts of the group
(`SearchContext.ordinaryAttempts`), and then its further attempts (`SearchContext.furtherAttempts`).
The wallet computes the list from the lists and the fixed context alone. -/
def attempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.policy.attemptLocks.flatMap fun L => sc.ordinaryAttempts lists L ++ sc.furtherAttempts lists L

/-! ## Membership -/

/-- An attempt is in the list of the attempts of a search exactly when it is an ordinary attempt or
a further attempt of a group of the policy. -/
theorem mem_attempts_iff_group (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ ∃ L ∈ sc.policy.attemptLocks,
      a ∈ sc.ordinaryAttempts lists L ∨ a ∈ sc.furtherAttempts lists L := by
  rw [attempts, List.mem_flatMap]
  exact exists_congr fun L => and_congr_right fun _ => List.mem_append

/-- An attempt is an ordinary attempt of a group of the policy exactly when it satisfies the
conditions for the rounds of the request and the value pools that the wallet computes from the
lists: `sc.AttemptOf (sc.eligiblePools lists) (sc.rounds lists)`. -/
theorem exists_mem_ordinaryAttempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    (∃ L ∈ sc.policy.attemptLocks, a ∈ sc.ordinaryAttempts lists L) ↔
      sc.AttemptOf (sc.eligiblePools lists) (sc.rounds lists) a := by
  rw [← sc.mem_attemptsFrom_iff, attemptsFrom, rounds, List.flatMap_assoc, List.mem_flatMap]
  rfl

/-- An attempt is in the list of the attempts of a search exactly when one of two cases holds. In
the first, it satisfies the conditions for the rounds of the request and the value pools that the
wallet computes from the lists (`SearchContext.AttemptOf`). In the second, it is a further attempt
of a group of the policy. -/
theorem mem_attempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.eligiblePools lists) (sc.rounds lists) a ∨
      ∃ L ∈ sc.policy.attemptLocks, a ∈ sc.furtherAttempts lists L := by
  rw [mem_attempts_iff_group, ← exists_mem_ordinaryAttempts_iff, ← exists_or]
  exact exists_congr fun L => and_or_left

/-- An ordinary attempt of a group has the lock classes of the group. -/
theorem locks_of_mem_ordinaryAttempts {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks}
    {a : Attempt} (h : a ∈ sc.ordinaryAttempts lists L) : a.locks = L := by
  obtain ⟨r, hr, ha⟩ := List.mem_flatMap.mp h
  rw [(locks_and_outputs_of_mem_roundAttempts ha).1]
  exact ((sc.mem_groupRounds_iff lists L r).mp hr).1

/-- An attempt of the list with a transparent output is an ordinary attempt of its group: a further
attempt has none. -/
theorem mem_ordinaryAttempts_of_outputs_ne_nil {sc : SearchContext} {lists : SearchLists}
    {a : Attempt} (ha : a ∈ sc.attempts lists) (hne : a.outputs ≠ []) :
    a ∈ sc.ordinaryAttempts lists a.locks := by
  obtain ⟨_, _, hord | hfur⟩ := (sc.mem_attempts_iff_group lists a).mp ha
  · exact (locks_of_mem_ordinaryAttempts hord).symm ▸ hord
  · exact absurd (of_mem_furtherAttempts hfur).2.2 hne

/-! ## A request without a source class, and another dust action -/

/-- The attempts of a search for a request without a source class are the attempts of each group of
the policy, in the order of the groups. For the lock classes `L` of a group, these are the attempt
in the value pool of the payments (`Attempt.paymentPool?`) and the attempts of the kind `general`
(`Attempt.generalAttempts`) for the value pools `sc.eligiblePools lists L`, without a transparent
output, and without the attempts for which the change strategy lists no change mode; and then the
further attempts of the group. -/
theorem attempts_of_no_sources {sc : SearchContext} (h : ∀ t, sc.isSourceClass t = false)
    (lists : SearchLists) :
    sc.attempts lists = sc.policy.attemptLocks.flatMap fun L =>
      ((Attempt.paymentPool? sc.payouts (sc.eligiblePools lists L) L).toList ++
        Attempt.generalAttempts (sc.eligiblePools lists L) L).filter sc.hasChangeMode ++
          sc.furtherAttempts lists L := by
  refine congrArg (List.flatMap · _) (funext fun L => congrArg (· ++ _) ?_)
  rw [ordinaryAttempts, attemptsFrom, groupRounds_of_no_sources h, List.flatMap_singleton]
  rfl

/-- The attempts do not depend on the dust action: the list of the attempts for
`sc.withDustAction action` is the list for `sc`, for the same lists of the search. -/
theorem attempts_withDustAction (sc : SearchContext) (action : DustAction)
    (lists : SearchLists) : (sc.withDustAction action).attempts lists = sc.attempts lists :=
  rfl

end SearchContext

end InputSelection
