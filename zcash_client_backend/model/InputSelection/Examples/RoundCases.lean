import InputSelection.AttemptFacts
import InputSelection.Examples.RoundFixtures

/-!
# Examples for the rounds of a search

The rounds of a request under two policies for locked notes; the attempts of a round with a
transparent output, with notes and without them, and of a round without an output; the attempts of a
list of rounds; the facts of an attempt that satisfies the conditions for a list of rounds; and the
order of the rounds and of the attempts.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.RoundCases

open InputSelection
open InputSelection.Examples.Fixtures (unlockedAlone unlockedFirst)
open InputSelection.Examples.RoundFixtures
  (sizedSearch p2pkhOutput unlockedRound ironwoodPools)

/-! ## The rounds of a request -/

/-- Under the policy `preferUnlocked`, a request has two rounds: the unlocked class alone, and then
both lock classes. Under the policy `exclude`, it has one. Each round has no transparent output, and
has notes. -/
example :
    sizedSearch.rounds =
        [{ locks := unlockedAlone, outputs := [], withNotes := true },
          { locks := unlockedFirst, outputs := [], withNotes := true }] ∧
      { sizedSearch with policy := .exclude }.rounds = [unlockedRound [] true] := by
  decide

/-- The rounds of a request are one round for each group, by `SearchContext.rounds_eq`, and each has
the lock classes of a group and no transparent output, by `SearchContext.of_mem_rounds`. -/
example (sc : SearchContext) :
    sc.rounds.length = sc.policy.attemptLocks.length ∧
      ∀ r ∈ sc.rounds, r.locks ∈ sc.policy.attemptLocks ∧ r.outputs = [] :=
  ⟨by rw [SearchContext.rounds_eq, List.length_map], fun _ h => SearchContext.of_mem_rounds h⟩

/-- The attempts of a search are those of each group without a transparent output, by
`SearchContext.attempts_eq_flatMap_attemptLocks`. Under the policy `exclude`, they are those of one
group. -/
example (lists : SearchLists) :
    let sc := { sizedSearch with policy := .exclude }
    sc.attempts lists =
      ((Attempt.paymentPool? sc.payouts (sc.eligiblePools lists unlockedAlone)
          unlockedAlone).toList ++
        Attempt.generalAttempts (sc.eligiblePools lists unlockedAlone) unlockedAlone).filter
          sc.hasChangeMode :=
  (SearchContext.attempts_eq_flatMap_attemptLocks _ lists).trans (List.append_nil _)

/-! ## The attempts of a round -/

/-- A P2PKH output worth 60,000. -/
def oneOutput : List SpendableOutput := [p2pkhOutput 60_000 0]

/-- The attempt with the unlocked class alone, the source value pools `sources`, the kind `kind` and
the outputs `outputs`. -/
def unlockedAttempt (sources : PoolSet) (kind : AttemptKind) (outputs : List SpendableOutput) :
    Attempt :=
  { sources := sources, locks := unlockedAlone, kind := kind, outputs := outputs }

/-- The attempts of a round with Ironwood as the only value pool. With an output and with notes, the
round has the output alone, and then the output with notes of Ironwood. Without notes, it has the
output alone. Without an output, it has the attempt in the value pool of the payments, Ironwood, and
then the attempt of the kind `general`. Without an output and without notes, it has no attempt. -/
example :
    let attempts := sizedSearch.roundAttempts (PoolSet.single .ironwood)
    attempts (unlockedRound oneOutput true) =
        [unlockedAttempt (fun _ => false) .general oneOutput,
          unlockedAttempt (PoolSet.single .ironwood) .general oneOutput] ∧
      attempts (unlockedRound oneOutput false) =
        [unlockedAttempt (fun _ => false) .general oneOutput] ∧
      attempts (unlockedRound [] true) =
        [unlockedAttempt (PoolSet.single .ironwood) .paymentPool [],
          unlockedAttempt (PoolSet.single .ironwood) .general []] ∧
      attempts (unlockedRound [] false) = [] := by
  decide

/-- When the change strategy lists no change mode, a round has no attempt, by
`SearchContext.mem_roundAttempts_iff`. -/
example (pools : PoolSet) (r : Round) (a : Attempt) :
    a ∉ { sizedSearch with listedModes := fun _ _ => [] }.roundAttempts pools r :=
  fun h => ((SearchContext.mem_roundAttempts_iff _ pools r a).mp h).1 rfl

/-- The attempt with the output alone and the attempt with notes of Ironwood, by
`Round.mem_toList_outputsAttempt?_iff` and `Round.mem_notesAttempts_iff`. -/
example :
    unlockedAttempt (fun _ => false) .general oneOutput ∈
        (unlockedRound oneOutput true).outputsAttempt?.toList ∧
      unlockedAttempt (PoolSet.single .ironwood) .general oneOutput ∈
        (unlockedRound oneOutput true).notesAttempts sizedSearch.payouts
          (PoolSet.single .ironwood) :=
  ⟨(Round.mem_toList_outputsAttempt?_iff ..).mpr ⟨List.cons_ne_nil _ _, rfl⟩,
    (Round.mem_notesAttempts_iff ..).mpr ⟨rfl, .inr ⟨1, Nat.le_refl 1, by decide, by decide⟩⟩⟩

/-- Every attempt of a round has its lock classes and its outputs, by
`SearchContext.locks_and_outputs_of_mem_roundAttempts`. -/
example (pools : PoolSet) (a : Attempt)
    (h : a ∈ sizedSearch.roundAttempts pools (unlockedRound oneOutput true)) :
    a.locks = unlockedAlone ∧ a.outputs = oneOutput :=
  SearchContext.locks_and_outputs_of_mem_roundAttempts h

/-! ## The conditions for an attempt in a list of rounds -/

/-- An attempt that satisfies the conditions for a round with the outputs `oneOutput` has these
outputs, by `SearchContext.AttemptOf.exists_round`. An attempt that satisfies the conditions for any
list of rounds has a source value pool or a transparent output, by
`SearchContext.AttemptOf.exists_source_or_outputs_ne_nil`. -/
example (pools : AttemptLocks → PoolSet) (a : Attempt)
    (h : sizedSearch.AttemptOf pools [unlockedRound oneOutput true] a) :
    a.outputs = oneOutput ∧ ((∃ x, a.sources x = true) ∨ a.outputs ≠ []) := by
  obtain ⟨r, hr, _, houtputs⟩ := h.exists_round
  rw [List.mem_singleton.mp hr] at houtputs
  exact ⟨houtputs, h.exists_source_or_outputs_ne_nil⟩

/-! ## The order -/

/-- The two groups of the policy of `sizedSearch` come in the order "the unlocked class alone, then
both lock classes", by `SearchContext.rounds_pairwise_both`; and no two rounds with the same lock
classes have the same outputs, by `SearchContext.rounds_pairwise_outputs`. -/
example :
    sizedSearch.rounds.Pairwise (fun r r' => r.locks.both = true → r'.locks.both = true) ∧
      sizedSearch.rounds.Pairwise (fun r r' =>
        r.locks = r'.locks → r'.outputs ≠ [] ∧ r.outputs ≠ r'.outputs) :=
  ⟨sizedSearch.rounds_pairwise_both, sizedSearch.rounds_pairwise_outputs⟩

/-- In a list of two rounds with the unlocked class alone, the first with `oneOutput` and the second
with one more output, the attempts come round after round. The first round has no notes, so the set
of the second round occurs with notes and the first set does not. -/
example :
    (sizedSearch.attemptsFrom ironwoodPools
        [unlockedRound oneOutput false, unlockedRound
          (oneOutput ++ [p2pkhOutput 7_000 1]) true]).map
        (fun a => (a.sources .ironwood, a.outputs.length)) =
      [(false, 1), (false, 2), (true, 2)] := by
  decide

/-- For each two attempts of a list of rounds with one set of outputs each, the outputs of the
earlier are those of the later or fewer, when this holds for each two rounds, by
`SearchContext.attemptsFrom_pairwise`. -/
example (sc : SearchContext) (pools : AttemptLocks → PoolSet) (rs : List Round)
    (h : rs.Pairwise fun r r' => r.outputs.length ≤ r'.outputs.length) :
    (sc.attemptsFrom pools rs).Pairwise fun a b => a.outputs.length ≤ b.outputs.length :=
  SearchContext.attemptsFrom_pairwise
    (fun _ _ => List.pairwise_of_forall_mem_list fun a ha b hb => by
      rw [(SearchContext.locks_and_outputs_of_mem_roundAttempts ha).2,
        (SearchContext.locks_and_outputs_of_mem_roundAttempts hb).2]
      exact Nat.le_refl _) h
    fun hS _ _ ho _ hb => by
      rw [ho, (SearchContext.locks_and_outputs_of_mem_roundAttempts hb).2]
      exact hS

end InputSelection.Examples.RoundCases
