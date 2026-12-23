import InputSelection.SweepPlan
import InputSelection.ChangeChoice
import InputSelection.DownwardSearch

/-!
# The procedure of a sweep

This module defines the procedure by which the wallet adds the notes of a sweep to the unswept
proposal of a result (`SearchContext.sweep`), for a sweep plan (`SweepPlan`). Write `x` for the
managed value pool. The wallet goes through the lists of the plan in order, and for each list `l`
through the counts `j` from the length of `l` down to 1. The new candidate is the candidate of the
result with the first `j` notes of `l` after the notes of `x`. For it, the wallet:

* tests the range of the new candidate (`Candidate.InRange`);
* chooses the change mode again (`SearchContext.chooseChangeMode`), over the list with splits that
  the change strategy lists for the attempt of the result with the further notes counted as spent;
* tests the conditions of the plan on the layout of the outcome (`SweepPlan.LayoutHolds`).

When the choice ends with an error or with no change mode, or when its outcome fails a condition on
the layout, the wallet does not keep the candidate and goes on to the next count. The wallet keeps
the first new candidate that passes (`SearchContext.sweepBalance?`), with the greatest count of its
list (`SearchContext.sweepList?`), and the wallet keeps the first list with such a candidate
(`SearchContext.sweepLists?`). When no new candidate passes, the value of the procedure is the
unswept proposal. A new candidate is never built on one that the wallet did not keep.

The module holds these theorems:

* the wallet keeps the new candidate with the further notes `extra` exactly when it passes the
  test of the range, the choice returns a change mode with a balance, and the conditions on the
  layout hold (`SearchContext.sweepBalance?_eq_some_iff`);
* the count that the wallet keeps for one list, and no count of a list
  (`SearchContext.sweepList?_eq_some_iff`, `SearchContext.sweepList?_eq_none_iff`);
* the list that the wallet keeps: the first list with a count that passes, and no list
  (`SearchContext.sweepLists?_eq_some_iff`, `SearchContext.sweepLists?_eq_none_iff`);
* the value of the procedure in each case (`SearchContext.sweep_of_some`,
  `SearchContext.sweep_of_none`): it is the unswept proposal or has more notes in the managed value
  pool (`SearchContext.sweep_eq_or_lt`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## A new candidate of a sweep -/

/-- The change mode and the balance of a new candidate of a sweep, when the wallet keeps it. The
argument `sc` is the fixed context. The argument `splitsOf` is the function that returns, for the
further notes of a candidate, the optional lists with splits that the change strategy lists when the
further notes count as spent; with `none`, the change strategy lists its change modes with one
change output (`SearchContext.modesFor`). The argument `a` is
the attempt of the result, `notes` holds the notes of the result in each value pool, `mu` is the
change mode of the unswept proposal, `plan` is the sweep plan, and `extra` is the further notes.
Write `notes'` for `Note.appendIn notes plan.pool extra`, and `c` for `Candidate.ofNotes notes'`.
The result is `some (m, b)` when three conditions hold:

* `c` passes the test of the range (`Candidate.InRange`);
* the choice over `sc.modesFor (splitsOf extra) a.kind a.sources` for `c` in the attempt `a`
  returns `.passes m b`;
* the conditions of `plan` on the layout hold for the layout of the unswept proposal in `mu` and
  the layout of `c` in `m` (`SweepPlan.LayoutHolds`).

The result is `none` otherwise. The choice is over the change modes for the kind and the source
value pools of `a`. These are the kind and the source value pools of the attempt of the proposal
when the managed value pool is a source value pool of `a` (`Attempt.withSources_ofNotes_appendIn`),
as the wallet ensures when it sweeps. For the new candidate, the bound on the rise of the mode fee
for one more spend in a source value pool still holds; no hypothesis of the model implies that the
new candidate passes the tests, nor that it passes them in the change mode of the unswept proposal.
So the wallet tests each new candidate. -/
def sweepBalance? (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (extra : List Note) :
    Option (ChangeMode × TransactionBalance) :=
  if (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).InRange then
    match sc.chooseChangeMode a (Candidate.ofNotes (Note.appendIn notes plan.pool extra))
        (sc.modesFor (splitsOf extra) a.kind a.sources) with
    | .passes m b =>
      if plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes).counts)
          (sc.layout.layout (sc.attemptContext a) m
            (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).counts) then
        some (m, b)
      else none
    | .noChangeMode => none
    | .error _ => none
  else none

variable {sc : SearchContext}
  {splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {mu : ChangeMode} {bu : TransactionBalance} {plan : SweepPlan}

/-- The wallet keeps the new candidate with the further notes `extra`, with the change mode `m`
and the balance `b`, exactly when the new candidate passes the test of the range, the choice for it
returns `.passes m b`, and the conditions of the plan on the layout hold. -/
theorem sweepBalance?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (extra : List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepBalance? splitsOf a notes mu plan extra = some (m, b) ↔
      (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).InRange ∧
        sc.chooseChangeMode a (Candidate.ofNotes (Note.appendIn notes plan.pool extra))
          (sc.modesFor (splitsOf extra) a.kind a.sources) = .passes m b ∧
        plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes).counts)
          (sc.layout.layout (sc.attemptContext a) m
            (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).counts) := by
  unfold sweepBalance?
  by_cases hrange : (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).InRange
  · rw [ite_eq_left hrange]
    cases hch : sc.chooseChangeMode a (Candidate.ofNotes (Note.appendIn notes plan.pool extra))
        (sc.modesFor (splitsOf extra) a.kind a.sources) with
    | passes m' b' =>
      by_cases hlay : plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes).counts)
          (sc.layout.layout (sc.attemptContext a) m'
            (Candidate.ofNotes (Note.appendIn notes plan.pool extra)).counts)
      · dsimp only
        rw [ite_eq_left hlay, Option.some.injEq, Prod.mk.injEq, EvaluationOutcome.passes.injEq]
        constructor
        · intro ⟨hm, hb⟩
          refine ⟨hrange, ⟨hm, hb⟩, ?_⟩
          rw [← hm]
          exact hlay
        · intro ⟨_, hmb, _⟩
          exact hmb
      · dsimp only
        rw [ite_eq_right hlay]
        constructor
        · intro h
          nomatch h
        · intro ⟨_, hmb, hl⟩
          obtain ⟨hm, _⟩ := EvaluationOutcome.passes.inj hmb
          rw [hm] at hlay
          exact absurd hl hlay
    | noChangeMode =>
      exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
    | error e =>
      exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  · rw [ite_eq_right hrange]
    exact ⟨fun h => (nomatch h), fun ⟨h, _⟩ => absurd h hrange⟩

/-! ## The counts of one list -/

/-- The count that the wallet keeps for one list of a sweep plan. The arguments `sc`, `splitsOf`,
`a`, `notes`, `mu` and `plan` are those of `SearchContext.sweepBalance?`, and `l` is the list. The
wallet goes through the counts `j` from the length of `l` down to 1 (`DownwardSearch.firstSome`).
The result is `some (j, m, b)` for the first count `j` whose new candidate, with the first `j`
notes of `l`, the wallet keeps with the change mode `m` and the balance `b`, and `none` when the
wallet keeps no count. -/
def sweepList? (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (l : List Note) :
    Option (Nat × ChangeMode × TransactionBalance) :=
  DownwardSearch.firstSome (fun j => sc.sweepBalance? splitsOf a notes mu plan (l.take j)) l.length

/-- The wallet keeps the count `j` of the list `l`, with `m` and `b`, exactly when `j` is a count
from 1 to the length of `l`, the wallet keeps the new candidate with the first `j` notes of `l`
with `m` and `b`, and the wallet keeps no new candidate with a greater count up to the length of
`l`. -/
theorem sweepList?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (l : List Note) (j : Nat)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepList? splitsOf a notes mu plan l = some (j, m, b) ↔
      1 ≤ j ∧ j ≤ l.length ∧ sc.sweepBalance? splitsOf a notes mu plan (l.take j) = some (m, b) ∧
        ∀ i, j < i → i ≤ l.length → sc.sweepBalance? splitsOf a notes mu plan (l.take i) = none :=
  DownwardSearch.firstSome_eq_some_iff _ l.length j (m, b)

/-- The wallet keeps no count of the list `l` exactly when it keeps no new candidate with the first
`i` notes of `l`, for every count `i` from 1 to the length of `l`. -/
theorem sweepList?_eq_none_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (l : List Note) :
    sc.sweepList? splitsOf a notes mu plan l = none ↔
      ∀ i, 1 ≤ i → i ≤ l.length → sc.sweepBalance? splitsOf a notes mu plan (l.take i) = none :=
  DownwardSearch.firstSome_eq_none_iff _ l.length

/-! ## The lists of a plan -/

/-- The further notes that the wallet keeps for a sweep plan. The arguments are those of
`SearchContext.sweepBalance?`. The wallet goes through the lists of `plan` in order. The result is
`some (l.take j, m, b)` for the first list `l` for which the wallet keeps a count
(`SearchContext.sweepList?`), with that count `j`, the change mode `m` and the balance `b`, and
`none` when the wallet keeps no count of any list. -/
def sweepLists? (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) :
    Option (List Note × ChangeMode × TransactionBalance) :=
  plan.lists.findSome? fun l =>
    (sc.sweepList? splitsOf a notes mu plan l).map fun r => (l.take r.1, r.2)

/-- The wallet keeps the further notes `extra`, with `m` and `b`, exactly when the lists of the plan
are `pre ++ l :: post`, the wallet keeps no count of any list of `pre`, the wallet keeps the count
`j` of `l` with `m` and `b`, and `extra` is the first `j` notes of `l`. -/
theorem sweepLists?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) (extra : List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepLists? splitsOf a notes mu plan = some (extra, m, b) ↔
      ∃ pre l post j, plan.lists = pre ++ l :: post ∧
        (∀ l' ∈ pre, sc.sweepList? splitsOf a notes mu plan l' = none) ∧
        sc.sweepList? splitsOf a notes mu plan l = some (j, m, b) ∧ extra = l.take j := by
  unfold sweepLists?
  rw [List.findSome?_eq_some_iff]
  constructor
  · intro ⟨pre, l, post, hl, hsome, hpre⟩
    obtain ⟨r, hr, hre⟩ := Option.map_eq_some_iff.mp hsome
    obtain ⟨j, m', b'⟩ := r
    obtain ⟨he, hmb⟩ := Prod.mk.inj hre
    obtain ⟨hm, hb⟩ := Prod.mk.inj hmb
    refine ⟨pre, l, post, j, hl, fun l' hl' => Option.map_eq_none_iff.mp (hpre l' hl'), ?_,
      he.symm⟩
    rw [hr, ← hm, ← hb]
  · intro ⟨pre, l, post, j, hl, hpre, hsome, he⟩
    refine ⟨pre, l, post, hl, ?_, fun l' hl' => Option.map_eq_none_iff.mpr (hpre l' hl')⟩
    rw [hsome, he]
    rfl

/-- The wallet keeps no further notes exactly when it keeps no count of any list of the plan. -/
theorem sweepLists?_eq_none_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (plan : SweepPlan) :
    sc.sweepLists? splitsOf a notes mu plan = none ↔
      ∀ l ∈ plan.lists, sc.sweepList? splitsOf a notes mu plan l = none := by
  unfold sweepLists?
  rw [List.findSome?_eq_none_iff]
  exact forall_congr' fun l => imp_congr_right fun _ => Option.map_eq_none_iff

/-! ## The proposal of a sweep -/

/-- The proposal of a sweep. The arguments `sc`, `splitsOf`, `a`, `notes`, `mu` and `plan` are
those of `SearchContext.sweepBalance?`, and `bu` is the balance of the unswept proposal. When the
wallet keeps the further notes `extra` with the change mode `m` and the balance `b`
(`SearchContext.sweepLists?`), the result is the proposal of the notes
`Note.appendIn notes plan.pool extra` with `m` and `b` (`Proposal.withNotes`). Otherwise the result
is the unswept proposal: the attempt `a`, the notes `notes`, the change mode `mu` and the balance
`bu`. The procedure has no error. The change modes of each new candidate are those for the kind and
the source value pools of `a` (`SearchContext.sweepBalance?`); these are the kind and the source
value pools of the attempt of the proposal when the managed value pool is a source value pool of
`a`. -/
def sweep (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    Proposal :=
  match sc.sweepLists? splitsOf a notes mu plan with
  | some (extra, m, b) => Proposal.withNotes a (Note.appendIn notes plan.pool extra) m b
  | none => { attempt := a, notes := notes, changeMode := mu, balance := bu }

/-- The proposal of a sweep when the wallet keeps the further notes `extra` with `m` and `b`. -/
theorem sweep_of_some {extra : List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : sc.sweepLists? splitsOf a notes mu plan = some (extra, m, b)) :
    sc.sweep splitsOf a notes mu bu plan =
      Proposal.withNotes a (Note.appendIn notes plan.pool extra) m b := by
  rw [sweep, h]

/-- The proposal of a sweep when the wallet keeps no further notes: the unswept proposal. -/
theorem sweep_of_none (h : sc.sweepLists? splitsOf a notes mu plan = none) :
    sc.sweep splitsOf a notes mu bu plan =
      { attempt := a, notes := notes, changeMode := mu, balance := bu } := by
  rw [sweep, h]

/-- The further notes that the wallet keeps are the first `j` notes of a list of the plan, for a
count `j` from 1 to the length of the list. -/
theorem exists_of_sweepLists?_eq_some {extra : List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : sc.sweepLists? splitsOf a notes mu plan = some (extra, m, b)) :
    ∃ l ∈ plan.lists, ∃ j, 1 ≤ j ∧ j ≤ l.length ∧ extra = l.take j ∧
      sc.sweepBalance? splitsOf a notes mu plan extra = some (m, b) := by
  obtain ⟨pre, l, post, j, hl, _, hsome, he⟩ := (sweepLists?_eq_some_iff ..).mp h
  obtain ⟨hj1, hjl, hbal, _⟩ := (sweepList?_eq_some_iff ..).mp hsome
  refine ⟨l, ?_, j, hj1, hjl, he, ?_⟩
  · rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  · rw [he]
    exact hbal

/-- The proposal of a sweep is the unswept proposal, or it has more notes than the result in the
managed value pool. -/
theorem sweep_eq_or_lt (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    sc.sweep splitsOf a notes mu bu plan =
        { attempt := a, notes := notes, changeMode := mu, balance := bu } ∨
      (notes plan.pool).length <
        ((sc.sweep splitsOf a notes mu bu plan).notes plan.pool).length := by
  cases h : sc.sweepLists? splitsOf a notes mu plan with
  | none => exact Or.inl (sweep_of_none h)
  | some r =>
    obtain ⟨extra, m, b⟩ := r
    obtain ⟨l, _, j, hj1, hjl, he, _⟩ := exists_of_sweepLists?_eq_some h
    refine Or.inr ?_
    rw [sweep_of_some h]
    show (notes plan.pool).length < (Note.appendIn notes plan.pool extra plan.pool).length
    rw [Note.appendIn_self, List.length_append, he, List.length_take_of_le hjl]
    omega

end SearchContext

end InputSelection
