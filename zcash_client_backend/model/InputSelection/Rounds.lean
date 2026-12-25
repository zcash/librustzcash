import InputSelection.Attempts

/-!
# The rounds of a request and the attempts of a search, in their order

This module defines a round of the search (`Round`), the rounds of a request in the order in which
the wallet makes them (`SearchContext.rounds`), and the list of the attempts of a search
(`SearchContext.attempts`), computed from the note lists of the search and the fixed context alone.

A round has the lock classes of a group and a set of transparent outputs that every candidate of the
round spends. A round has first the attempt with these outputs alone, when the set is not empty
(`Round.outputsAttempt?`). It has then the attempts with notes, when the wallet searches the notes
in the round (`Round.notesAttempts`). The attempts with notes begin with the attempt in the value
pool of the payments, when the set of outputs is empty, every payout of the request is a payment in
one value pool, and that value pool has queries and an eligible note in the lock classes of the
round. The attempts whose source value pools are the first one, the first two, and so on, of the
value pools with queries and such an eligible note follow, in the pool order. The wallet knows these
value pools from the oldest-first lists: the count `SearchLists.eligibleCount` is positive
(`SearchContext.eligiblePools`). The wallet makes no attempt for which the change strategy lists no
change mode, and makes every other attempt of the round (`SearchContext.roundAttempts`).

The groups of lock classes of the policy come in the order of `LockedInputPolicy.attemptLocks`, and
each group has its rounds together (`SearchContext.rounds`). Each group has one round, with the
empty set of transparent outputs and with notes (`SearchContext.groupRounds`).

The module holds these theorems:

* an attempt is in the list exactly when it satisfies the conditions for the rounds of the request
  and the value pools that the wallet computes from the lists (`SearchContext.AttemptOf`,
  `SearchContext.mem_attempts_iff`);
* the rounds of a request are one round for each group, without a transparent output
  (`SearchContext.rounds_eq`), and its attempts are those of each group
  (`SearchContext.attempts_eq_flatMap_attemptLocks`);
* the rule context of an attempt is the rule context of its kind
  (`SearchContext.attemptContext_eq`), and the list does not depend on the dust action
  (`SearchContext.attempts_withDustAction`).

The order of the attempts is in the module `RoundOrder`. The facts about each attempt of the list,
and the value pools of each group from the view of the wallet, are in the module `AttemptFacts`. No
definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rounds -/

/-- A round of the search. The structure holds the lock classes of the round (`locks`), a set of
transparent outputs that every candidate of the round spends, as a list (`outputs`), and whether the
wallet searches the notes in the round (`withNotes`). -/
structure Round where
  /-- The lock classes of the round: those of its group. -/
  locks : AttemptLocks
  /-- The transparent outputs that every candidate of the round spends. -/
  outputs : List SpendableOutput
  /-- Whether the wallet makes the search of the notes in the round. With `true`, the round can have
  no attempt with notes: no value pool with queries has an eligible note in its lock classes, or the
  change strategy lists no change mode for these attempts. With `false`, the round can have no
  attempt at all: it has no output, or the change strategy lists no change mode for its outputs
  alone. -/
  withNotes : Bool
  deriving DecidableEq

namespace Round

/-- The attempt of a round with its transparent outputs alone, before the test of its change modes.
The argument `r` is the round. When `r.outputs` is not empty, the result is the attempt without a
source value pool, with the lock classes and the outputs of `r` and the kind `general`. The result
is `none` when `r.outputs` is empty. -/
def outputsAttempt? (r : Round) : Option Attempt :=
  if r.outputs = [] then none
  else some { sources := fun _ => false, locks := r.locks, kind := .general, outputs := r.outputs }

/-- The attempts of a round with notes, before the test of their change modes. The argument `r` is
the round, `po` is the payouts of the request, and `pools` is the set of the value pools with
queries that have an eligible note in the lock classes of `r`. When `r.withNotes` is `false`, the
result is empty. Otherwise it is the attempt in the value pool of the payments
(`Attempt.paymentPool?`), when `r.outputs` is empty, followed by the attempts of the kind `general`
(`Attempt.generalAttempts`), each with the lock classes and the outputs of `r`. A transaction that
spends a transparent output and pays into a value pool moves value into that value pool, so a round
with a transparent output has no attempt in the value pool of the payments. -/
def notesAttempts (r : Round) (po : Payouts) (pools : PoolSet) : List Attempt :=
  if r.withNotes then
    (if r.outputs = [] then (Attempt.paymentPool? po pools r.locks).toList else []) ++
      Attempt.generalAttempts pools r.locks r.outputs
  else []

/-- An attempt is the attempt of a round with its outputs alone exactly when the round has an
output, and the attempt has no source value pool, the lock classes and the outputs of the round, and
the kind `general`. -/
theorem mem_toList_outputsAttempt?_iff (r : Round) (a : Attempt) :
    a ∈ r.outputsAttempt?.toList ↔ r.outputs ≠ [] ∧
      a = { sources := fun _ => false, locks := r.locks, kind := .general
            outputs := r.outputs } := by
  unfold outputsAttempt?
  by_cases h : r.outputs = []
  · rw [ite_eq_left h]
    exact ⟨fun hm => absurd hm List.not_mem_nil, fun hm => absurd h hm.1⟩
  · rw [ite_eq_right h, Option.toList_some, List.mem_singleton]
    exact ⟨fun hm => ⟨h, hm⟩, fun hm => hm.2⟩

/-- An attempt is an attempt of a round with notes exactly when the wallet searches the notes in the
round, and one of two cases holds. In the first, the round has no transparent output, every payout
is a payment in a value pool `x` of `pools`, and the attempt has the only source value pool `x`, the
lock classes of the round and the kind `paymentPool`. In the second, the attempt has the source
value pools `pools.firstPools k` for some `k` from 1 to the number of value pools of `pools`, the
lock classes and the outputs of the round, and the kind `general`. -/
theorem mem_notesAttempts_iff (r : Round) (po : Payouts) (pools : PoolSet) (a : Attempt) :
    a ∈ r.notesAttempts po pools ↔ r.withNotes = true ∧
      ((r.outputs = [] ∧ ∃ x, po.InOnePool x ∧ pools x = true ∧
          a = { sources := PoolSet.single x, locks := r.locks, kind := .paymentPool }) ∨
        ∃ k, 1 ≤ k ∧ k ≤ pools.card ∧
          a = { sources := pools.firstPools k, locks := r.locks, kind := .general
                outputs := r.outputs }) := by
  unfold notesAttempts
  by_cases hn : r.withNotes = true
  · rw [ite_eq_left hn, List.mem_append, Attempt.mem_generalAttempts_iff]
    by_cases ho : r.outputs = []
    · rw [ite_eq_left ho, Attempt.mem_toList_paymentPool?_iff]
      exact ⟨fun h => ⟨hn, h.imp (fun hx => ⟨ho, hx⟩) id⟩, fun h => h.2.imp (fun hx => hx.2) id⟩
    · rw [ite_eq_right ho]
      exact ⟨fun h => ⟨hn, .inr (h.resolve_left List.not_mem_nil)⟩,
        fun h => .inr (h.2.resolve_left fun hx => ho hx.1)⟩
  · rw [ite_eq_right hn]
    exact ⟨fun h => absurd h List.not_mem_nil, fun h => absurd h.1 hn⟩

end Round

/-! ## The attempts of a round and the list of the attempts -/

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

/-- The attempts of one round, in the order in which the wallet makes them. The argument `sc` is the
fixed context, `pools` is the set of the value pools with queries that have an eligible note in the
lock classes of the round, and `r` is the round. The result is the attempt with the outputs of the
round alone (`Round.outputsAttempt?`), followed by the attempts with notes (`Round.notesAttempts`),
without the attempts for which the change strategy lists no change mode. -/
def roundAttempts (sc : SearchContext) (pools : PoolSet) (r : Round) : List Attempt :=
  (r.outputsAttempt?.toList ++ r.notesAttempts sc.payouts pools).filter sc.hasChangeMode

/-- The attempts of a list of rounds, for given value pools of each group. The argument `sc` is the
fixed context, and `rs` holds the rounds in their order. For the lock classes `L` of a group,
`pools L` is the set of the value pools with queries that have an eligible note in `L`. The result
is the attempts of each round of `rs`, round after round in that order
(`SearchContext.roundAttempts`). -/
def attemptsFrom (sc : SearchContext) (pools : AttemptLocks → PoolSet) (rs : List Round) :
    List Attempt :=
  rs.flatMap fun r => sc.roundAttempts (pools r.locks) r

/-- The rounds of a group of lock classes, in their order. The argument `L` is the lock classes of
the group. The group has one round, with the empty set of transparent outputs and with notes. -/
def groupRounds (L : AttemptLocks) : List Round :=
  [{ locks := L, outputs := [], withNotes := true }]

/-- The rounds of a request, in the order in which the wallet makes them. The argument `sc` is the
fixed context. The groups of lock classes come first in the order: the result has the rounds of the
first group of `sc.policy.attemptLocks`, then the rounds of the second group, if the policy has one.
Within a group, the order is that of its sets of transparent outputs (`SearchContext.groupRounds`).
So the wallet uses a note or a transparent output of the other lock class only after every round
with the preferred lock class alone. This definition alone sets the order of the rounds. -/
def rounds (sc : SearchContext) : List Round :=
  sc.policy.attemptLocks.flatMap groupRounds

/-- The value pools with queries that have an eligible note in the lock classes `L`, from the note
lists of a search. The argument `sc` is the fixed context, `lists` is the note lists, and `L` is
the lock classes. The value pool `x` is in the result when `x` has queries and the count
`lists.eligibleCount L x` is positive. -/
def eligiblePools (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) : PoolSet :=
  fun x => sc.queried x && decide (0 < lists.eligibleCount L x)

/-- The attempts of a search, in the order in which the wallet makes them. The argument `sc` is
the fixed context, and `lists` is the note lists of the search. The result is
`sc.attemptsFrom (sc.eligiblePools lists) sc.rounds`: the attempts of the rounds of the request. The
wallet computes it from the lists and the fixed context alone. -/
def attempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.attemptsFrom (sc.eligiblePools lists) sc.rounds

/-- The conditions under which the wallet makes an attempt in a list of rounds. The argument `sc` is
the fixed context, and `rs` is the list of rounds. For the lock classes `L` of a group, `pools L` is
the set of the value pools with queries that have an eligible note in `L`. An attempt satisfies the
conditions in three cases, for a round `r` of `rs`. In each case, the attempt has the lock classes
and the outputs of `r`.

* The attempt with the outputs of `r` alone: `r` has a transparent output, and the change strategy
  lists a change mode for the attempt.
* The attempt in the value pool `x` of the payments: the wallet searches the notes in `r`, `r` has
  no transparent output, every payout of the request is a payment in `x`, `x` is in `pools r.locks`,
  the change strategy lists a change mode for the kind `paymentPool` and the only source value pool
  `x`, and the attempt has the source value pools `PoolSet.single x`.
* An attempt with notes and the kind `general`: the wallet searches the notes in `r`, `k` is a
  number from 1 to the number of value pools of `pools r.locks`, the change strategy lists a change
  mode for the attempt, and the attempt has the first `k` value pools of `pools r.locks` as its
  source value pools. -/
inductive AttemptOf (sc : SearchContext) (pools : AttemptLocks → PoolSet) (rs : List Round) :
    Attempt → Prop where
  /-- The attempt with the outputs of the round `r` alone. -/
  | outputsAlone {r : Round} (hr : r ∈ rs) (houtputs : r.outputs ≠ [])
      (hlisted : sc.listedModes .general (Attempt.sourceSummary
        { sources := fun _ => false, locks := r.locks, kind := .general
          outputs := r.outputs }) ≠ []) :
      AttemptOf sc pools rs
        { sources := fun _ => false, locks := r.locks, kind := .general, outputs := r.outputs }
  /-- The attempt in the value pool `x` of the payments. -/
  | paymentPool {x : Pool} {r : Round} (hr : r ∈ rs) (hnotes : r.withNotes = true)
      (houtputs : r.outputs = []) (hpay : sc.payouts.InOnePool x) (hx : pools r.locks x = true)
      (hlisted : sc.changeModes .paymentPool (PoolSet.single x) ≠ []) :
      AttemptOf sc pools rs { sources := PoolSet.single x, locks := r.locks, kind := .paymentPool }
  /-- The attempt with the kind `general` and the first `k` value pools of `pools r.locks` as its
  source value pools. -/
  | general {k : Nat} {r : Round} (hr : r ∈ rs) (hnotes : r.withNotes = true) (hk : 1 ≤ k)
      (hle : k ≤ (pools r.locks).card)
      (hlisted : sc.listedModes .general (Attempt.sourceSummary
        { sources := (pools r.locks).firstPools k, locks := r.locks, kind := .general
          outputs := r.outputs }) ≠ []) :
      AttemptOf sc pools rs
        { sources := (pools r.locks).firstPools k, locks := r.locks, kind := .general
          outputs := r.outputs }

/-! ## Membership -/

/-- An attempt is an attempt of a round exactly when the change strategy lists a change mode for it,
and it is the attempt with the outputs of the round alone or an attempt of the round with notes. -/
theorem mem_roundAttempts_iff (sc : SearchContext) (pools : PoolSet) (r : Round) (a : Attempt) :
    a ∈ sc.roundAttempts pools r ↔ sc.listedModes a.kind a.sourceSummary ≠ [] ∧
      (a ∈ r.outputsAttempt?.toList ∨ a ∈ r.notesAttempts sc.payouts pools) := by
  rw [roundAttempts, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff, and_comm]

/-- Every attempt of `sc.roundAttempts pools r` has the lock classes and the outputs of `r`. -/
theorem locks_and_outputs_of_mem_roundAttempts {sc : SearchContext} {pools : PoolSet} {r : Round}
    {a : Attempt} (h : a ∈ sc.roundAttempts pools r) :
    a.locks = r.locks ∧ a.outputs = r.outputs := by
  obtain ⟨_, hm⟩ := (mem_roundAttempts_iff sc pools r a).mp h
  rcases hm with hm | hm
  · obtain ⟨_, rfl⟩ := (r.mem_toList_outputsAttempt?_iff a).mp hm
    exact ⟨rfl, rfl⟩
  · obtain ⟨_, ⟨ho, _, _, _, rfl⟩ | ⟨_, _, _, rfl⟩⟩ :=
      (r.mem_notesAttempts_iff sc.payouts pools a).mp hm
    · exact ⟨rfl, ho.symm⟩
    · exact ⟨rfl, rfl⟩

/-- An attempt is in `sc.attemptsFrom pools rs` exactly when it satisfies the conditions
`sc.AttemptOf pools rs`. -/
theorem mem_attemptsFrom_iff (sc : SearchContext) (pools : AttemptLocks → PoolSet)
    (rs : List Round) (a : Attempt) : a ∈ sc.attemptsFrom pools rs ↔ sc.AttemptOf pools rs a := by
  rw [attemptsFrom, List.mem_flatMap]
  constructor
  · intro ⟨r, hr, ha⟩
    obtain ⟨hlisted, hm⟩ := (mem_roundAttempts_iff sc _ r a).mp ha
    rcases hm with hm | hm
    · obtain ⟨houtputs, rfl⟩ := (r.mem_toList_outputsAttempt?_iff a).mp hm
      exact .outputsAlone hr houtputs hlisted
    · obtain ⟨hnotes, ⟨houtputs, x, hpay, hx, rfl⟩ | ⟨k, hk1, hk2, rfl⟩⟩ :=
        (r.mem_notesAttempts_iff _ _ a).mp hm
      · exact .paymentPool hr hnotes houtputs hpay hx hlisted
      · exact .general hr hnotes hk1 hk2 hlisted
  · intro h
    cases h with
    | @outputsAlone r hr houtputs hlisted =>
      exact ⟨r, hr, (mem_roundAttempts_iff sc _ r _).mpr
        ⟨hlisted, .inl ((r.mem_toList_outputsAttempt?_iff _).mpr ⟨houtputs, rfl⟩)⟩⟩
    | @paymentPool x r hr hnotes houtputs hpay hx hlisted =>
      exact ⟨r, hr, (mem_roundAttempts_iff sc _ r _).mpr ⟨hlisted, .inr
        ((r.mem_notesAttempts_iff _ _ _).mpr ⟨hnotes, .inl ⟨houtputs, x, hpay, hx, rfl⟩⟩)⟩⟩
    | @general k r hr hnotes hk1 hk2 hlisted =>
      exact ⟨r, hr, (mem_roundAttempts_iff sc _ r _).mpr ⟨hlisted, .inr
        ((r.mem_notesAttempts_iff _ _ _).mpr ⟨hnotes, .inr ⟨k, hk1, hk2, rfl⟩⟩)⟩⟩

/-- An attempt is in the list of the attempts of a search exactly when it satisfies the conditions
for the rounds of the request and the value pools that the wallet computes from the lists:
`sc.AttemptOf (sc.eligiblePools lists) sc.rounds`. -/
theorem mem_attempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.eligiblePools lists) sc.rounds a :=
  sc.mem_attemptsFrom_iff _ _ a

/-! ## The rounds of a request -/

/-- The rounds of a request are one round for each group of the policy, in the order of the groups:
the round with the lock classes of the group, the empty set of transparent outputs, and notes. -/
theorem rounds_eq (sc : SearchContext) :
    sc.rounds = sc.policy.attemptLocks.map fun L =>
      { locks := L, outputs := [], withNotes := true } := by
  rw [rounds, ← List.flatMap_singleton' (sc.policy.attemptLocks.map _), List.flatMap_map]
  rfl

/-- A round of a request has the lock classes of a group of the policy, and no transparent output.
-/
theorem of_mem_rounds {sc : SearchContext} {r : Round} (h : r ∈ sc.rounds) :
    r.locks ∈ sc.policy.attemptLocks ∧ r.outputs = [] := by
  rw [rounds_eq] at h
  obtain ⟨L, hL, rfl⟩ := List.mem_map.mp h
  exact ⟨hL, rfl⟩

/-- The attempts of a search are the attempts of each group of the policy, in the order of the
groups. For the lock classes `L` of a group, these are the attempt in the value pool of the payments
(`Attempt.paymentPool?`) and the attempts of the kind `general` (`Attempt.generalAttempts`) for the
value pools `sc.eligiblePools lists L`, without a transparent output, and without the attempts for
which the change strategy lists no change mode. -/
theorem attempts_eq_flatMap_attemptLocks (sc : SearchContext) (lists : SearchLists) :
    sc.attempts lists = sc.policy.attemptLocks.flatMap fun L =>
      ((Attempt.paymentPool? sc.payouts (sc.eligiblePools lists L) L).toList ++
        Attempt.generalAttempts (sc.eligiblePools lists L) L).filter sc.hasChangeMode := by
  rw [attempts, attemptsFrom, rounds_eq, List.flatMap_map]
  rfl

/-- The attempts do not depend on the dust action: the list of the attempts for
`sc.withDustAction action` is the list for `sc`, for the same note lists. -/
theorem attempts_withDustAction (sc : SearchContext) (action : DustAction)
    (lists : SearchLists) : (sc.withDustAction action).attempts lists = sc.attempts lists :=
  rfl

end SearchContext

end InputSelection
