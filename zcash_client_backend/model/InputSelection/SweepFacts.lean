import InputSelection.SweepSound

/-!
# The layout and the fee of a proposal of a sweep

This module holds the facts of the layout and of the fee of the proposal of a sweep
(`SearchContext.sweep`). Write `x` for the managed value pool, `mu` for the change mode of the
unswept proposal, and `P` for the proposal of the sweep.

The module holds these theorems:

* the conditions of the plan on the layout hold for `P` when `P` has further notes
  (`SearchContext.sweep_layoutHolds`). With `SweepPlan.LayoutHolds.shielded_eq`, every bundle
  outside `x` of `P` is the bundle of the unswept proposal: the same spends, real outputs, dummy
  outputs, logical actions and ZIP 218 number. With `SweepPlan.LayoutHolds.changePool_eq_some_iff`,
  the change of `P` goes to a value pool `y` other than `x` exactly when the change of `mu` goes to
  `y`, with the same number of change outputs. The change of `P` and the change of `mu` can both go
  to `x` with different numbers of change outputs;
* the transaction of `P` pays at least the mode fee of the change mode of `P` for the spend counts
  of its candidate, and the value is conserved (`SearchContext.sweep_fee`). No theorem compares the
  fee of `P` with the fee of the unswept proposal: the proposal of a sweep can pay a higher fee and
  have less change than the unswept proposal.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v v' : WalletView}
  {splitsOf : List Note → Option (AttemptKind → PoolSet → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {mu : ChangeMode}
  {bu : TransactionBalance} {plan : SweepPlan}

/-! ## The layout -/

/-- The conditions on the layout of a proposal of a sweep. Let the proposal `P` of the sweep have
other notes in the managed value pool than the result. Then the conditions of the plan on the layout
hold (`SweepPlan.LayoutHolds`) for the layout of the unswept proposal in `mu` and the layout of the
candidate of `P` in the change mode of `P`, both in the rule context of `a`. -/
theorem sweep_layoutHolds
    (hne : (sc.sweep splitsOf a notes mu bu plan).notes plan.pool ≠ notes plan.pool) :
    plan.LayoutHolds
      (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes).counts)
      (sc.layout.layout (sc.attemptContext a) (sc.sweep splitsOf a notes mu bu plan).changeMode
        (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes).counts) := by
  cases h : sc.sweepLists? splitsOf a notes mu plan with
  | none =>
    rw [sweep_of_none h] at hne
    exact absurd rfl hne
  | some r =>
    obtain ⟨extra, m, b⟩ := r
    obtain ⟨_, _, _, _, _, _, hbal⟩ := exists_of_sweepLists?_eq_some h
    obtain ⟨_, _, hlay⟩ := (sweepBalance?_eq_some_iff ..).mp hbal
    rw [sweep_of_some h]
    exact hlay

/-! ## The fee -/

/-- The fee of a proposal of a sweep. Under the hypotheses of
`SearchContext.sweep_sound`, the transaction of the proposal `P` of the sweep pays at
least the mode fee of the change mode of `P` for the spend counts of its candidate, in the rule
context of its attempt; and the input totals of its candidate sum to the payouts with the ZIP 233
amount, the fee that it pays, and the values of its change outputs. -/
theorem sweep_fee
    (hu : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sources) notes mu bu)
    (ha : a ∈ sc.attempts lists) (hx : a.sources plan.pool = true)
    (hvalid : plan.ListsValid v' a notes) :
    sc.layout.modeFeeUnder sc.feeRule
        (sc.attemptContext (sc.sweep splitsOf a notes mu bu plan).attempt)
        (sc.sweep splitsOf a notes mu bu plan).changeMode
        (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes).counts ≤
      (sc.sweep splitsOf a notes mu bu plan).balance.feePaid.val ∧
    sumPools (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes).totals =
      sc.payouts.total + (sc.sweep splitsOf a notes mu bu plan).balance.feePaid.val +
        ((sc.sweep splitsOf a notes mu bu plan).balance.changeValues.map Zatoshis.val).sum := by
  have hs := sweep_sound (bu := bu) hu ha hx hvalid
  exact ⟨hs.fee.modeFee_le, hs.conservation⟩

end SearchContext

end InputSelection
