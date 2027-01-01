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
* tests that the change mode of the outcome has a change output (`ChangeMode.HasChangeOutput`);
* tests the conditions of the plan on the layout of the outcome (`SweepPlan.LayoutHolds`);
* tests that the transaction of the outcome pays at most as much above its mode fee as the
  transaction of the unswept proposal pays above its own mode fee
  (`TransactionBalance.ExcessAtMost`). The amount that a transaction pays above its mode fee is the
  fee that it pays less the mode fee of its change mode for its spend counts;
* tests that the transaction of the outcome pays at most the fee that the transaction of the unswept
  proposal pays plus the total value of the first `j` notes of `l`
  (`TransactionBalance.PaysAtMost`).

A new candidate passes when it passes these six tests. When the choice ends with an error or with no
change mode, or when its outcome has no change output or fails the conditions on the layout or a
condition on the fee, the wallet does not keep the candidate, tries no other change mode for it, and
goes on to the next count.

The test of the change output is on the change mode of the outcome alone. The change mode of the
unswept proposal can be one without a change output. Without a change output, the whole value of
the swept notes would be part of the fee that the transaction pays.

The last two tests are the two conditions on the fee. Neither implies the other. By the first, the
amount above the mode fee does not grow. By the second, the fee that the transaction pays rises by
at most the value of the whole part of the list, not of each note. The total value of the change of
a candidate that the wallet keeps is then at least that of the unswept proposal
(`SearchContext.sweep_change_le`). The mode fee can rise by more than the value of the part, when
the amount above the mode fee falls. The bundle of the managed value pool has at most the logical
actions of the plan (`SweepPlan.LayoutHolds`), so the rise of the mode fee has a bound of its own
(`SearchContext.sweep_modeFee_le`).

The wallet keeps the first new candidate that passes (`SearchContext.sweepBalance?`), with the
greatest count of its list (`SearchContext.sweepList?`), and the wallet keeps the first list with
such a candidate (`SearchContext.sweepLists?`). When no new candidate passes, the value of the
procedure is the unswept proposal. A new candidate is never built on one that the wallet did not
keep.

The module holds these theorems:

* the layout of a new candidate has the transparent part of the layout of the unswept proposal
  exactly when the two change modes have the same sizes of transparent change outputs
  (`SearchContext.layout_transparent_appendIn_iff`);
* the wallet keeps the new candidate with the further notes `extra` exactly when it passes the test
  of the range, the choice returns a change mode with a change output and with a balance, the
  conditions on the layout hold, and the two conditions on the fee hold
  (`SearchContext.sweepBalance?_eq_some_iff`);
* the count that the wallet keeps for one list, and no count of a list
  (`SearchContext.sweepList?_eq_some_iff`, `SearchContext.sweepList?_eq_none_iff`);
* the list that the wallet keeps: the first list with a count that passes, and no list
  (`SearchContext.sweepLists?_eq_some_iff`, `SearchContext.sweepLists?_eq_none_iff`);
* the value of the procedure in each case (`SearchContext.sweep_of_some`,
  `SearchContext.sweep_of_none`): it is the unswept proposal or has more notes in the managed value
  pool, has a change output, and passes the conditions of the plan on the layout and the two
  conditions on the fee (`SearchContext.sweep_eq_or_kept`, with the corollaries
  `SearchContext.sweep_eq_or_lt` and `SearchContext.sweep_eq_or_passes`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## A new candidate of a sweep -/

/-- The change mode and the balance of a new candidate of a sweep, when the wallet keeps it. The
argument `sc` is the fixed context. The argument `splitsOf` is the function that returns, for the
further notes of a candidate, the optional lists with splits that the change strategy lists when the
further notes count as spent; with `none`, the change strategy lists its change modes that are not
splits (`SearchContext.modesFor`). The argument `a` is the attempt of the result, `notes` holds the
notes of the result in each value pool, `mu` is the change mode of the unswept proposal, `bu` is its
balance, `plan` is the sweep plan, and `extra` is the further notes. Write `notes'` for
`Note.appendIn notes plan.pool extra`, and `c` for `Candidate.ofNotes notes' a.outputs`. The result
is `some (m, b)` when six conditions hold:

* `c` passes the test of the range (`Candidate.InRange`);
* the choice over `sc.modesFor (splitsOf extra) a.kind a.sourceSummary` for `c` in the attempt `a`
  returns `.passes m b`;
* `m` has a change output (`ChangeMode.HasChangeOutput`);
* the conditions of `plan` on the layout hold for the layout of the unswept proposal in `mu` and
  the layout of `c` in `m` (`SweepPlan.LayoutHolds`);
* the transaction of `b` pays at most as much above its mode fee as the transaction of `bu` pays
  above its own mode fee (`TransactionBalance.ExcessAtMost`), each mode fee taken for its own
  change mode and spend counts, in the rule context of `a`;
* the transaction of `b` pays at most `bu.feePaid.val + Note.valueSum extra`
  (`TransactionBalance.PaysAtMost`): the fee that the transaction of `bu` pays plus the total value
  of the further notes.

The wallet tests the last four conditions on the change mode that the choice returns, and tries no
other change mode. The result is `none` otherwise. The choice is over the change modes for the kind
and the source summary of `a`. These are the kind and the source summary of the attempt of the
proposal when the managed value pool is a source value pool of `a`
(`Attempt.withSources_ofNotes_appendIn`), as the wallet ensures when it sweeps. For the new
candidate, the bound on the rise of the mode fee for one more spend in a source value pool still
holds; no hypothesis of the model implies that the new candidate passes the tests, nor that it
passes them in the change mode of the unswept proposal. So the wallet tests each new candidate. -/
def sweepBalance? (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (extra : List Note) :
    Option (ChangeMode × TransactionBalance) :=
  if (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).InRange then
    match sc.chooseChangeMode a (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs)
        (sc.modesFor (splitsOf extra) a.kind a.sourceSummary) with
    | .passes m b =>
      if m.HasChangeOutput ∧
          plan.LayoutHolds
            (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
            (sc.layout.layout (sc.attemptContext a) m
              (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts) ∧
          b.ExcessAtMost
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts)
            bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
              (Candidate.ofNotes notes a.outputs).counts) ∧
          b.PaysAtMost (bu.feePaid.val + Note.valueSum extra) then
        some (m, b)
      else none
    | .noChangeMode => none
    | .error _ => none
  else none

/-- The transparent part of the layout of a new candidate. The layout of the candidate of
`Note.appendIn notes x extra` in `m` has the transparent part of the layout of the candidate of
`notes` in `mu`, both in the rule context of `a`, exactly when `m` and `mu` have the same sizes of
transparent change outputs: both candidates spend the transparent outputs that every candidate of
`a` spends. So the condition of a sweep plan on the transparent part (`SweepPlan.LayoutHolds`) is a
condition on the change mode that the choice returns. -/
theorem layout_transparent_appendIn_iff (sc : SearchContext) (a : Attempt)
    (notes : Pool → List Note) (mu m : ChangeMode) (x : Pool) (extra : List Note) :
    (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes (Note.appendIn notes x extra) a.outputs).counts).transparent =
      (sc.layout.layout (sc.attemptContext a) mu
        (Candidate.ofNotes notes a.outputs).counts).transparent ↔
      m.transparentOutputSizes = mu.transparentOutputSizes := by
  constructor
  · intro h
    have hout := congrArg TransparentLayout.outputSizes h
    rw [LayoutContext.layout_transparent_outputSizes,
      LayoutContext.layout_transparent_outputSizes] at hout
    exact List.append_cancel_left hout
  · intro hout
    exact LayoutContext.layout_transparent_eq
      (fun _ hk => InputClass.ofParts_eq_of_pool?_eq_none _ _ _ hk) hout sc.layout _

variable {sc : SearchContext}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {mu : ChangeMode} {bu : TransactionBalance} {plan : SweepPlan}

/-- The wallet keeps the new candidate with the further notes `extra`, with the change mode `m` and
the balance `b`, exactly when the new candidate passes the test of the range, the choice for it
returns `.passes m b`, `m` has a change output, the conditions of the plan on the layout hold, the
transaction of `b` pays at most as much above its mode fee as the transaction of `bu` above its own,
and the transaction of `b` pays at most the fee of `bu` plus the total value of `extra`. -/
theorem sweepBalance?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (extra : List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepBalance? splitsOf a notes mu bu plan extra = some (m, b) ↔
      (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).InRange ∧
        sc.chooseChangeMode a (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs)
          (sc.modesFor (splitsOf extra) a.kind a.sourceSummary) = .passes m b ∧
        m.HasChangeOutput ∧ plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
          (sc.layout.layout (sc.attemptContext a) m
            (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts) ∧
        b.ExcessAtMost
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
            (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts)
          bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
            (Candidate.ofNotes notes a.outputs).counts) ∧
        b.PaysAtMost (bu.feePaid.val + Note.valueSum extra) := by
  unfold sweepBalance?
  by_cases hrange : (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).InRange
  · rw [ite_eq_left hrange]
    cases hch : sc.chooseChangeMode a
      (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs)
        (sc.modesFor (splitsOf extra) a.kind a.sourceSummary) with
    | passes m' b' =>
      by_cases hkeep : m'.HasChangeOutput ∧ plan.LayoutHolds
            (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
            (sc.layout.layout (sc.attemptContext a) m'
              (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts) ∧
          b'.ExcessAtMost
            (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m'
              (Candidate.ofNotes (Note.appendIn notes plan.pool extra) a.outputs).counts)
            bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
              (Candidate.ofNotes notes a.outputs).counts) ∧
          b'.PaysAtMost (bu.feePaid.val + Note.valueSum extra)
      · dsimp only
        rw [ite_eq_left hkeep, Option.some.injEq, Prod.mk.injEq, EvaluationOutcome.passes.injEq]
        constructor
        · intro ⟨hm, hb⟩
          refine ⟨hrange, ⟨hm, hb⟩, ?_⟩
          rw [← hm, ← hb]
          exact hkeep
        · intro ⟨_, hmb, _⟩
          exact hmb
      · dsimp only
        rw [ite_eq_right hkeep]
        constructor
        · intro h
          nomatch h
        · intro ⟨_, hmb, hkept⟩
          obtain ⟨hm, hb⟩ := EvaluationOutcome.passes.inj hmb
          rw [hm, hb] at hkeep
          exact absurd hkept hkeep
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
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (l : List Note) :
    Option (Nat × ChangeMode × TransactionBalance) :=
  DownwardSearch.firstSome (fun j => sc.sweepBalance? splitsOf a notes mu bu plan (l.take j))
    l.length

/-- The wallet keeps the count `j` of the list `l`, with `m` and `b`, exactly when `j` is a count
from 1 to the length of `l`, the wallet keeps the new candidate with the first `j` notes of `l`
with `m` and `b`, and the wallet keeps no new candidate with a greater count up to the length of
`l`. -/
theorem sweepList?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (l : List Note) (j : Nat)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepList? splitsOf a notes mu bu plan l = some (j, m, b) ↔
      1 ≤ j ∧ j ≤ l.length ∧ sc.sweepBalance? splitsOf a notes mu bu plan (l.take j) = some (m, b) ∧
        ∀ i, j < i → i ≤ l.length →
          sc.sweepBalance? splitsOf a notes mu bu plan (l.take i) = none :=
  DownwardSearch.firstSome_eq_some_iff _ l.length j (m, b)

/-- The wallet keeps no count of the list `l` exactly when it keeps no new candidate with the first
`i` notes of `l`, for every count `i` from 1 to the length of `l`. -/
theorem sweepList?_eq_none_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (l : List Note) :
    sc.sweepList? splitsOf a notes mu bu plan l = none ↔
      ∀ i, 1 ≤ i → i ≤ l.length → sc.sweepBalance? splitsOf a notes mu bu plan (l.take i) = none :=
  DownwardSearch.firstSome_eq_none_iff _ l.length

/-! ## The lists of a plan -/

/-- The further notes that the wallet keeps for a sweep plan. The arguments are those of
`SearchContext.sweepBalance?`. The wallet goes through the lists of `plan` in order. The result is
`some (l.take j, m, b)` for the first list `l` for which the wallet keeps a count
(`SearchContext.sweepList?`), with that count `j`, the change mode `m` and the balance `b`, and
`none` when the wallet keeps no count of any list. -/
def sweepLists? (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    Option (List Note × ChangeMode × TransactionBalance) :=
  plan.lists.findSome? fun l =>
    (sc.sweepList? splitsOf a notes mu bu plan l).map fun r => (l.take r.1, r.2)

/-- The wallet keeps the further notes `extra`, with `m` and `b`, exactly when the lists of the plan
are `pre ++ l :: post`, the wallet keeps no count of any list of `pre`, the wallet keeps the count
`j` of `l` with `m` and `b`, and `extra` is the first `j` notes of `l`. -/
theorem sweepLists?_eq_some_iff (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance)
    (plan : SweepPlan) (extra : List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    sc.sweepLists? splitsOf a notes mu bu plan = some (extra, m, b) ↔
      ∃ pre l post j, plan.lists = pre ++ l :: post ∧
        (∀ l' ∈ pre, sc.sweepList? splitsOf a notes mu bu plan l' = none) ∧
        sc.sweepList? splitsOf a notes mu bu plan l = some (j, m, b) ∧ extra = l.take j := by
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
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    sc.sweepLists? splitsOf a notes mu bu plan = none ↔
      ∀ l ∈ plan.lists, sc.sweepList? splitsOf a notes mu bu plan l = none := by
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
the source summary of `a` (`SearchContext.sweepBalance?`); these are the kind and the source summary
of the attempt of the proposal when the managed value pool is a source value pool of `a`. -/
def sweep (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    Proposal :=
  match sc.sweepLists? splitsOf a notes mu bu plan with
  | some (extra, m, b) => Proposal.withNotes a (Note.appendIn notes plan.pool extra) m b
  | none => { attempt := a, notes := notes, changeMode := mu, balance := bu }

/-- The proposal of a sweep when the wallet keeps the further notes `extra` with `m` and `b`. -/
theorem sweep_of_some {extra : List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : sc.sweepLists? splitsOf a notes mu bu plan = some (extra, m, b)) :
    sc.sweep splitsOf a notes mu bu plan =
      Proposal.withNotes a (Note.appendIn notes plan.pool extra) m b := by
  rw [sweep, h]

/-- The proposal of a sweep when the wallet keeps no further notes: the unswept proposal. -/
theorem sweep_of_none (h : sc.sweepLists? splitsOf a notes mu bu plan = none) :
    sc.sweep splitsOf a notes mu bu plan =
      { attempt := a, notes := notes, changeMode := mu, balance := bu } := by
  rw [sweep, h]

/-- The further notes that the wallet keeps are the first `j` notes of a list of the plan, for a
count `j` from 1 to the length of the list. -/
theorem exists_of_sweepLists?_eq_some {extra : List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : sc.sweepLists? splitsOf a notes mu bu plan = some (extra, m, b)) :
    ∃ l ∈ plan.lists, ∃ j, 1 ≤ j ∧ j ≤ l.length ∧ extra = l.take j ∧
      sc.sweepBalance? splitsOf a notes mu bu plan extra = some (m, b) := by
  obtain ⟨pre, l, post, j, hl, _, hsome, he⟩ := (sweepLists?_eq_some_iff ..).mp h
  obtain ⟨hj1, hjl, hbal, _⟩ := (sweepList?_eq_some_iff ..).mp hsome
  refine ⟨l, ?_, j, hj1, hjl, he, ?_⟩
  · rw [hl]
    exact List.mem_append_right pre List.mem_cons_self
  · rw [he]
    exact hbal

/-- The proposal `P` of a sweep is the unswept proposal, or five facts hold for it. The first fact
is that `P` has more notes than the result in the managed value pool. The second fact is that the
change mode of `P` has a change output. The third fact is that the conditions of the plan on the
layout hold (`SweepPlan.LayoutHolds`) for the layout of the unswept proposal in `mu` and the layout
of the candidate of `P` in the change mode of `P`. The fourth fact is that the transaction of `P`
pays at most as much above its mode fee as the transaction of `bu` pays above its own mode fee
(`TransactionBalance.ExcessAtMost`). The fifth fact is that the transaction of `P` pays at most the
fee of `bu` plus the total value of the further notes of `P` in the managed value pool
(`TransactionBalance.PaysAtMost`, `Proposal.furtherNotes`). Each layout and each mode fee is for its
own change mode and spend counts, in the rule context of `a`. -/
theorem sweep_eq_or_kept (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    sc.sweep splitsOf a notes mu bu plan =
        { attempt := a, notes := notes, changeMode := mu, balance := bu } ∨
      ((notes plan.pool).length <
        ((sc.sweep splitsOf a notes mu bu plan).notes plan.pool).length ∧
        (sc.sweep splitsOf a notes mu bu plan).changeMode.HasChangeOutput ∧ plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
          (sc.layout.layout (sc.attemptContext a) (sc.sweep splitsOf a notes mu bu plan).changeMode
            (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts) ∧
        (sc.sweep splitsOf a notes mu bu plan).balance.ExcessAtMost
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a)
            (sc.sweep splitsOf a notes mu bu plan).changeMode
            (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts)
          bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
            (Candidate.ofNotes notes a.outputs).counts) ∧
        (sc.sweep splitsOf a notes mu bu plan).balance.PaysAtMost (bu.feePaid.val + Note.valueSum
          ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool))) := by
  cases h : sc.sweepLists? splitsOf a notes mu bu plan with
  | none => exact Or.inl (sweep_of_none h)
  | some r =>
    obtain ⟨extra, m, b⟩ := r
    obtain ⟨l, _, j, hj1, hjl, he, hbal⟩ := exists_of_sweepLists?_eq_some h
    obtain ⟨_, _, hchange, hlay, hex, hpays⟩ := (sweepBalance?_eq_some_iff ..).mp hbal
    rw [sweep_of_some h]
    refine Or.inr ⟨?_, hchange, hlay, hex, ?_⟩
    · show (notes plan.pool).length < (Note.appendIn notes plan.pool extra plan.pool).length
      rw [Note.appendIn_self, List.length_append, he, List.length_take_of_le hjl]
      omega
    · rw [Proposal.furtherNotes_eq_of_append (Note.appendIn_self notes plan.pool extra)]
      exact hpays

/-- The proposal of a sweep is the unswept proposal, or it has more notes than the result in the
managed value pool (`SearchContext.sweep_eq_or_kept`). -/
theorem sweep_eq_or_lt (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    sc.sweep splitsOf a notes mu bu plan =
        { attempt := a, notes := notes, changeMode := mu, balance := bu } ∨
      (notes plan.pool).length <
        ((sc.sweep splitsOf a notes mu bu plan).notes plan.pool).length :=
  (sweep_eq_or_kept sc splitsOf a notes mu bu plan).imp_right And.left

/-- The proposal `P` of a sweep is the unswept proposal, or it has a change output and passes the
conditions of the plan on the layout and the two conditions on the fee
(`SearchContext.sweep_eq_or_kept`). -/
theorem sweep_eq_or_passes (sc : SearchContext)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (mu : ChangeMode) (bu : TransactionBalance) (plan : SweepPlan) :
    sc.sweep splitsOf a notes mu bu plan =
        { attempt := a, notes := notes, changeMode := mu, balance := bu } ∨
      ((sc.sweep splitsOf a notes mu bu plan).changeMode.HasChangeOutput ∧ plan.LayoutHolds
          (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
          (sc.layout.layout (sc.attemptContext a) (sc.sweep splitsOf a notes mu bu plan).changeMode
            (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts) ∧
        (sc.sweep splitsOf a notes mu bu plan).balance.ExcessAtMost
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a)
            (sc.sweep splitsOf a notes mu bu plan).changeMode
            (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts)
          bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
            (Candidate.ofNotes notes a.outputs).counts) ∧
        (sc.sweep splitsOf a notes mu bu plan).balance.PaysAtMost (bu.feePaid.val + Note.valueSum
          ((sc.sweep splitsOf a notes mu bu plan).furtherNotes notes plan.pool))) :=
  (sweep_eq_or_kept sc splitsOf a notes mu bu plan).imp_right And.right

end SearchContext

end InputSelection
