import InputSelection.Rounds

/-!
# The attempts of a request, in their order

This module defines the list of the attempts of a request in the order in which the wallet makes
them (`SearchContext.attempts`). The groups of lock classes of the policy come in the order of
`LockedInputPolicy.attemptLocks`. The attempts of each group are its ordinary attempts
(`SearchContext.ordinaryAttempts`): those of the rounds of the group, round after round. The wallet
computes the list from the lists of the search and the fixed context alone.

The module holds these theorems:

* the list is the list of the attempts of all rounds of the request
  (`SearchContext.attempts_eq_attemptsFrom`);
* an attempt is in the list exactly when it satisfies the conditions for the rounds of the request
  and the value pools that the wallet computes from the lists (`SearchContext.mem_attempts_iff`);
* for a request without a source class, the attempts of each group are those of its one round
  (`SearchContext.attempts_of_no_sources`);
* the list does not depend on the dust action (`SearchContext.attempts_withDustAction`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace SearchContext

/-! ## The list of the attempts -/

/-- The attempts of a search, in the order in which the wallet makes them. The argument `sc` is the
fixed context, and `lists` is the lists of the search. The result is the attempts of each group of
`sc.policy.attemptLocks`, group after group (`SearchContext.ordinaryAttempts`). The wallet computes
it from the lists and the fixed context alone. -/
def attempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.policy.attemptLocks.flatMap (sc.ordinaryAttempts lists)

/-- The attempts of a search are the attempts of all rounds of the request, in the order of the
rounds: `sc.attemptsFrom (sc.eligiblePools lists) (sc.rounds lists)`. -/
theorem attempts_eq_attemptsFrom (sc : SearchContext) (lists : SearchLists) :
    sc.attempts lists = sc.attemptsFrom (sc.eligiblePools lists) (sc.rounds lists) := by
  rw [attemptsFrom, rounds, List.flatMap_assoc]
  rfl

/-! ## Membership -/

/-- An attempt is in the list of the attempts of a search exactly when it satisfies the conditions
for the rounds of the request and the value pools that the wallet computes from the lists:
`sc.AttemptOf (sc.eligiblePools lists) (sc.rounds lists)`. -/
theorem mem_attempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.eligiblePools lists) (sc.rounds lists) a := by
  rw [attempts_eq_attemptsFrom]
  exact sc.mem_attemptsFrom_iff _ _ a

/-! ## A request without a source class, and another dust action -/

/-- The attempts of a search for a request without a source class are the attempts of each group of
the policy, in the order of the groups. For the lock classes `L` of a group, these are the attempt
in the value pool of the payments (`Attempt.paymentPool?`) and the attempts of the kind `general`
(`Attempt.generalAttempts`) for the value pools `sc.eligiblePools lists L`, without a transparent
output, and without the attempts for which the change strategy lists no change mode. -/
theorem attempts_of_no_sources {sc : SearchContext} (h : ∀ t, sc.isSourceClass t = false)
    (lists : SearchLists) :
    sc.attempts lists = sc.policy.attemptLocks.flatMap fun L =>
      ((Attempt.paymentPool? sc.payouts (sc.eligiblePools lists L) L).toList ++
        Attempt.generalAttempts (sc.eligiblePools lists L) L).filter sc.hasChangeMode := by
  refine congrArg (List.flatMap · _) (funext fun L => ?_)
  rw [ordinaryAttempts, attemptsFrom, groupRounds_of_no_sources h, List.flatMap_singleton]
  rfl

/-- The attempts do not depend on the dust action: the list of the attempts for
`sc.withDustAction action` is the list for `sc`, for the same lists of the search. -/
theorem attempts_withDustAction (sc : SearchContext) (action : DustAction)
    (lists : SearchLists) : (sc.withDustAction action).attempts lists = sc.attempts lists :=
  rfl

end SearchContext

end InputSelection
