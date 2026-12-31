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
* when `P` has further notes, `P` has a change output (`SearchContext.sweep_hasChangeOutput`). The
  unswept proposal can have none;
* the transaction of `P` pays at most as much above its mode fee as the transaction of the unswept
  proposal pays above its own mode fee (`SearchContext.sweep_excessAtMost`), with no hypothesis;
* the transaction of `P` pays at most the fee that the transaction of the unswept proposal pays plus
  the total value `D` of the further inputs of `P` (`SearchContext.sweep_feePaid_le`), with no
  hypothesis. When the attempt of `P` is that of the result (`SearchContext.sweep_attempt`), its
  further inputs are its further notes;
* the rise of the mode fee (`SearchContext.sweep_modeFee_le`), for a result with a note in the
  managed value pool. When the wallet keeps a part of a list, the mode fee of `P` is at most the
  mode fee of the unswept proposal plus the floor of the fee rule for each logical action of the
  plan beyond those of the bundle of `x` of the unswept proposal, and no more when that bundle has
  at least the logical actions of the plan. When the wallet keeps no part, `P` is the unswept
  proposal;
* the change and the mode fee of `P` are together at least the change and the mode fee of the
  unswept proposal plus `D` (`SearchContext.sweep_change_add_modeFee_le`);
* the total value of the change outputs of `P` is at least that of the unswept proposal
  (`SearchContext.sweep_change_le`). The bound is on the total value, 0 for a transaction without a
  change output, and not on the value of each change output. The mode fee of `P` can be higher than
  the mode fee of the unswept proposal, also by more than `D`, when the amount above the mode fee
  falls.

The other facts of the fee of `P` are those of a sound proposal with further inputs, from
`SearchContext.sweep_sound`: `P` pays at least its mode fee (`.fee.modeFee_le`, with the attempt of
`SearchContext.sweep_attempt`), the value of `P` is conserved (`.conservation`), the input totals of
`P` are those of the result plus `D` (`.extendsNotes.sumClasses_totals`), and the change and the fee
of `P` are together the change and the fee of the unswept proposal plus `D` (`.change_add_feePaid`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v v' : WalletView}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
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
      (sc.layout.layout (sc.attemptContext a) mu (Candidate.ofNotes notes a.outputs).counts)
      (sc.layout.layout (sc.attemptContext a) (sc.sweep splitsOf a notes mu bu plan).changeMode
        (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts) := by
  rcases sweep_eq_or_passes sc splitsOf a notes mu bu plan with h | ⟨_, hlay, _⟩
  · rw [h] at hne
    exact absurd rfl hne
  · exact hlay

/-- The change output of a proposal of a sweep. Let the proposal `P` of the sweep have other notes
in the managed value pool than the result. Then the change mode of `P` has a change output. -/
theorem sweep_hasChangeOutput
    (hne : (sc.sweep splitsOf a notes mu bu plan).notes plan.pool ≠ notes plan.pool) :
    (sc.sweep splitsOf a notes mu bu plan).changeMode.HasChangeOutput := by
  rcases sweep_eq_or_passes sc splitsOf a notes mu bu plan with h | ⟨hchange, _⟩
  · rw [h] at hne
    exact absurd rfl hne
  · exact hchange

/-! ## The fee -/

/-- The amount above the mode fee of a proposal of a sweep. The transaction of the proposal `P` of
the sweep pays at most as much above its mode fee as the transaction of the unswept proposal pays
above its own mode fee (`TransactionBalance.ExcessAtMost`): each mode fee for its own change mode
and spend counts, in the rule context of `a`. When the wallet keeps no candidate, `P` is the
unswept proposal, and the two amounts are equal. The theorem has no hypothesis, and holds for every
`splitsOf`, also for `fun _ => none`, with which the wallet finishes a proposal of a request when
the choice for the result returns no change mode. -/
theorem sweep_excessAtMost :
    (sc.sweep splitsOf a notes mu bu plan).balance.ExcessAtMost
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a)
        (sc.sweep splitsOf a notes mu bu plan).changeMode
        (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts)
      bu (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
        (Candidate.ofNotes notes a.outputs).counts) := by
  rcases sweep_eq_or_passes sc splitsOf a notes mu bu plan with h | ⟨_, _, hex, _⟩
  · rw [h]
    exact Nat.le_refl _
  · exact hex

/-- The fee that the transaction of a proposal of a sweep pays. The transaction of the proposal `P`
of the sweep pays at most the fee of `bu` plus the total value of the further inputs of `P`
(`Proposal.freeValue`). When the wallet keeps no candidate, `P` is the unswept proposal, and the
transaction pays the fee of `bu`. The theorem has no hypothesis, and holds for every `splitsOf`. -/
theorem sweep_feePaid_le :
    (sc.sweep splitsOf a notes mu bu plan).balance.PaysAtMost
      (bu.feePaid.val + (sc.sweep splitsOf a notes mu bu plan).freeValue a notes) := by
  rcases sweep_eq_or_passes sc splitsOf a notes mu bu plan with h | ⟨_, _, _, hpays⟩
  · rw [h]
    exact Nat.le_add_right _ _
  · exact Nat.le_trans hpays
      (Nat.add_le_add_left (Proposal.valueSum_furtherNotes_le_freeValue a notes _ plan.pool) _)

/-- The rise of the mode fee of a proposal of a sweep. Write `F_s` for the mode fee of the change
mode of the proposal `P` of the sweep for the spend counts of its candidate, `F_u` for the mode fee
of `mu` for the spend counts of the candidate of `notes`, both in the rule context of `a`, and `A_u`
for the logical actions of the bundle of the managed value pool in the layout of the unswept
proposal. Then `F_s ≤ F_u + (plan.maxActions - A_u) * sc.feeRule.floor`, where
`plan.maxActions - A_u` is a subtraction of natural numbers, 0 when `plan.maxActions ≤ A_u`. Under
the ZIP 317 fee rule the floor is the marginal fee. There are two cases. When the wallet keeps a
part of a list, the bundle of the managed value pool of `P` has at most `plan.maxActions` logical
actions, and the layout of `P` has at most `plan.maxActions - A_u` more logical actions than the
layout of the unswept proposal if `A_u < plan.maxActions`, and no more otherwise
(`SweepPlan.LayoutHolds.totalLogicalActions_le`, `SweepPlan.LayoutHolds.modeFeeUnder_le`). With
`plan.maxActions < A_u`, the bundle has fewer logical actions, and the mode fee need not fall: below
the grace actions, or under a fixed fee, it stays the same. When the wallet keeps no part, `P` is
the unswept proposal, whose bundle can have more logical actions than `plan.maxActions`, and
`F_s = F_u`. The hypothesis is that the result has a note in the managed value pool, so that `P` has
the source classes of the result. The theorem holds for every `splitsOf`. -/
theorem sweep_modeFee_le (hnotes : notes plan.pool ≠ []) :
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a)
        (sc.sweep splitsOf a notes mu bu plan).changeMode
        (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts ≤
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
        (Candidate.ofNotes notes a.outputs).counts +
        (plan.maxActions - ((sc.layout.layout (sc.attemptContext a) mu
          (Candidate.ofNotes notes a.outputs).counts).shielded plan.pool).logicalActions) *
          sc.feeRule.floor := by
  have hpos := List.length_pos_iff.mpr hnotes
  rcases sweep_eq_or_passes sc splitsOf a notes mu bu plan with h | ⟨_, hlay, _⟩
  · rw [h]
    exact Nat.le_add_right _ _
  · refine hlay.modeFeeUnder_le (iff_of_true hpos ?_) sc.feeRule
    rcases sweep_eq_or_lt sc splitsOf a notes mu bu plan with h | hlt
    · rw [h]
      exact hpos
    · exact Nat.lt_trans hpos hlt

/-- The change and the mode fee of a proposal of a sweep. Write `P` for the proposal of the sweep,
`F_s` and `F_u` for the mode fees of `SearchContext.sweep_modeFee_le`, `B` for the fee that a
transaction pays, `C` for the sum of the values of its change outputs, and `D` for the total value
of the further inputs of `P` (`Proposal.freeValue`). Under the hypotheses of
`SearchContext.sweep_sound`, `C_u + D + F_u ≤ C_s + F_s`: the change and the mode fee of `P`
together are at least the change and the mode fee of the unswept proposal plus `D`. Write `E` for
the fee that a transaction pays less its mode fee. Each transaction pays at least its mode fee
(`SearchContext.ProposalSound.fee` for the unswept proposal, `SearchContext.FurtherInputsSound.fee`
for `P`). So `C_s + F_s + E_s = C_u + D + F_u + E_u`
(`SearchContext.FurtherInputsSound.change_add_feePaid`) and `E_s ≤ E_u`
(`SearchContext.sweep_excessAtMost`). The theorem holds for every `splitsOf`. -/
theorem sweep_change_add_modeFee_le
    (hu : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sourceSummary) notes mu bu)
    (ha : a ∈ sc.attempts lists) (hx : a.sources plan.pool = true)
    (hvalid : plan.ListsValid v' a notes) :
    (bu.changeValues.map Zatoshis.val).sum +
        (sc.sweep splitsOf a notes mu bu plan).freeValue a notes +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) mu
          (Candidate.ofNotes notes a.outputs).counts ≤
      ((sc.sweep splitsOf a notes mu bu plan).balance.changeValues.map Zatoshis.val).sum +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a)
          (sc.sweep splitsOf a notes mu bu plan).changeMode
          (Candidate.ofNotes (sc.sweep splitsOf a notes mu bu plan).notes a.outputs).counts := by
  have hsum := (sweep_sound (bu := bu) hu ha hx hvalid).change_add_feePaid
  have hex := sweep_excessAtMost (sc := sc) (splitsOf := splitsOf) (a := a) (notes := notes)
    (mu := mu) (bu := bu) (plan := plan)
  unfold TransactionBalance.ExcessAtMost at hex
  omega

/-- The change of a proposal of a sweep. Under the hypotheses of `SearchContext.sweep_sound`, the
values of the change outputs of the proposal `P` of the sweep sum to at least the sum of the values
of the change outputs of the unswept proposal. The sum is 0 for a transaction without a change
output. The theorem has no bound on the value of one change output: `P` can have another number of
change outputs than the unswept proposal. The theorem holds for every `splitsOf`. -/
theorem sweep_change_le
    (hu : sc.ProposalSound v a (sc.modesFor (splitsOf []) a.kind a.sourceSummary) notes mu bu)
    (ha : a ∈ sc.attempts lists) (hx : a.sources plan.pool = true)
    (hvalid : plan.ListsValid v' a notes) :
    (bu.changeValues.map Zatoshis.val).sum ≤
      ((sc.sweep splitsOf a notes mu bu plan).balance.changeValues.map Zatoshis.val).sum := by
  have hsum := (sweep_sound (bu := bu) hu ha hx hvalid).change_add_feePaid
  have hpays := sweep_feePaid_le (sc := sc) (splitsOf := splitsOf) (a := a) (notes := notes)
    (mu := mu) (bu := bu) (plan := plan)
  unfold TransactionBalance.PaysAtMost at hpays
  omega

end SearchContext

end InputSelection
