import InputSelection.FurtherTests

/-!
# The sweep plan of a note-management policy

A note-management policy is a running component of the wallet that keeps the notes of one value
pool, the managed value pool, close to a target distribution of values. After the search has a
result and the wallet has chosen the change mode of the unswept proposal, the policy can admit small
notes of the managed value pool that the wallet spends in addition to the inputs of the result, to
consolidate them. These further notes are a sweep. This module defines what the policy returns for a
sweep, and the conditions on its outcome:

* a sweep plan (`SweepPlan`): the managed value pool, the greatest number of logical actions of the
  bundle of the managed value pool that the policy allows, and the lists of notes that the policy
  admits, in its order of preference. In the model these values are inputs: the model has neither
  their computation nor the queries from which the policy makes the lists;
* what must hold of the lists of a sweep plan (`SweepPlan.ListsValid`): each note is a spendable
  note of the managed value pool in a view of the wallet, with a lock class of the attempt of the
  result, is worth more than 0, and has a position that no note of the result in the managed value
  pool has; and the notes of one list have distinct positions;
* the conditions of a sweep plan on the layout of a candidate (`SweepPlan.LayoutHolds`): the bundle
  of the managed value pool has at most the logical actions of the plan, and every other bundle has
  the spends and the real outputs that it has in the unswept proposal. The bound is on the layout of
  the candidate, which can have fewer logical actions than the layout of the unswept proposal: the
  choice can return a change mode with fewer change outputs for the candidate;
* the condition on the amount above the mode fee (`TransactionBalance.ExcessAtMost`): the amount
  that a transaction pays above its mode fee is the fee that it pays less its mode fee, and the
  transaction of the candidate pays at most as much above its mode fee as the transaction of the
  unswept proposal above its own.

The other condition on the fee of a candidate is `TransactionBalance.PaysAtMost` of the module
`Balance`, with the fee that the unswept proposal pays plus the total value of the notes of the
sweep as the amount. The module `SweepStep` states both conditions for a candidate.

The two failures of storage are two different inputs. When storage gives no answer to the request to
storage before the choice of the change mode of the unswept proposal, the change strategy lists no
change mode with two or more change outputs for any candidate, and the policy has no sweep plan: in
the model, the lists with splits are `none` for every list of further notes, and the wallet has no
sweep plan (`none`); the wallet then adds free inputs. When storage gives no answer to a query of a
sweep, the wallet uses no answer of the other queries of the sweep, and keeps the change mode of the
unswept proposal: in the model, the sweep plan has no list (`lists := []`), and the proposal is the
unswept proposal, with no free input.

The module holds these theorems:

* each of the first notes of a list of a plan whose lists satisfy `SweepPlan.ListsValid` satisfies
  the conditions of the lists (`SweepPlan.ListsValid.of_mem_take`);
* for layouts in one layout context and one context of the rules, with the conditions on the layout,
  every bundle outside the managed value pool is the bundle of the unswept proposal, with all its
  numbers (`SweepPlan.LayoutHolds.shielded_eq`); every value pool `y` other than the managed value
  pool has the same number of change outputs as in the unswept proposal
  (`SweepPlan.LayoutHolds.changeCountIn_eq`); and the change of the candidate goes to `y` exactly
  when the change of the unswept proposal goes to `y`, with the same number of change outputs
  (`SweepPlan.LayoutHolds.changePool_eq_some_iff`);
* with the conditions on the layout, the total logical actions of the candidate are at most those of
  the unswept proposal plus the logical actions of the plan beyond those of the bundle of the
  managed value pool of the unswept proposal, and no more when that bundle has at least the logical
  actions of the plan (`SweepPlan.LayoutHolds.totalLogicalActions_le`). Under the same conditions,
  the mode fee of the candidate is at most that of the unswept proposal plus the floor of the fee
  rule for each of those logical actions (`SweepPlan.LayoutHolds.modeFeeUnder_le`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Sweep plans -/

/-- A sweep plan, with the notes that a note-management policy admits for a sweep. A note-management
policy is a running component of the wallet that keeps the notes of one value pool, the managed
value pool, close to a target distribution of values. A sweep is the further notes that the wallet
spends, in the managed value pool, in addition to the inputs of a result, to consolidate small notes
for the policy. The structure holds the managed value pool; the greatest number of logical actions,
with padding, of the bundle of the managed value pool that the policy allows; and the lists of notes
of the managed value pool that the policy admits, in its order of preference. The policy reads the
notes of the lists from storage, with the notes of the candidate of the result excluded. A wallet
without a policy, a policy without a sweep plan, and a policy that gets no answer to the request to
storage before the choice of the change mode of the unswept proposal have no sweep plan. When
storage gives no answer to a query of a sweep, the sweep plan has no list. -/
structure SweepPlan where
  /-- The managed value pool. -/
  pool : Pool
  /-- The greatest number of logical actions of the bundle of the managed value pool. -/
  maxActions : Nat
  /-- The lists of notes that the policy admits, in its order of preference. -/
  lists : List (List Note)
  deriving DecidableEq, Repr

namespace SweepPlan

/-! ## What must hold of the lists of a sweep plan -/

/-- The lists of a sweep plan fit the result. The argument `plan` is the sweep plan, `v` is the
view of the wallet from which the policy reads the notes of the lists, `a` is the attempt of the
result, and `notes` holds the notes of the result in each value pool. The structure holds four
facts about every note of every list of `plan`:

* the note is a spendable note of the managed value pool in `v`, with a lock class of `a`;
* the note is worth more than 0;
* no note of the result in the managed value pool has the position of the note;
* the notes of each list have distinct positions.

The facts hold when the policy takes every note of a list from the answers of storage for the
managed value pool and the lock classes of `a`, with the notes of the result excluded and a least
value that is exclusive, and puts no note into one list twice. Two lists can hold the same note,
because the wallet keeps the notes of one list only; the structure requires distinct positions
within each list, and not across lists. -/
structure ListsValid (plan : SweepPlan) (v : WalletView) (a : Attempt) (notes : Pool → List Note) :
    Prop where
  /-- Every note of a list is a spendable note of the managed value pool, with a lock class of the
  attempt. -/
  spendable : ∀ l ∈ plan.lists, ∀ note ∈ l, ∃ c ∈ a.locks.classes, note ∈ (v plan.pool).notes c
  /-- Every note of a list is worth more than 0. -/
  positive : ∀ l ∈ plan.lists, ∀ note ∈ l, 0 < note.value
  /-- No note of the result in the managed value pool has the position of a note of a list. -/
  notInResult : ∀ l ∈ plan.lists, ∀ note ∈ l, note.position ∉ (notes plan.pool).map Note.position
  /-- The notes of each list have distinct positions. -/
  distinctPositions : ∀ l ∈ plan.lists, Note.DistinctPositions l

/-- `SweepPlan.ListsValid` holds exactly when its four facts hold. -/
theorem listsValid_iff (plan : SweepPlan) (v : WalletView) (a : Attempt)
    (notes : Pool → List Note) :
    plan.ListsValid v a notes ↔
      ((∀ l ∈ plan.lists, ∀ note ∈ l, ∃ c ∈ a.locks.classes, note ∈ (v plan.pool).notes c) ∧
        (∀ l ∈ plan.lists, ∀ note ∈ l, 0 < note.value) ∧
        (∀ l ∈ plan.lists, ∀ note ∈ l, note.position ∉ (notes plan.pool).map Note.position) ∧
        ∀ l ∈ plan.lists, Note.DistinctPositions l) :=
  ⟨fun h => ⟨h.spendable, h.positive, h.notInResult, h.distinctPositions⟩,
    fun ⟨h1, h2, h3, h4⟩ => ⟨h1, h2, h3, h4⟩⟩

/-- `SweepPlan.ListsValid` is decidable. -/
instance (plan : SweepPlan) (v : WalletView) (a : Attempt) (notes : Pool → List Note) :
    Decidable (plan.ListsValid v a notes) :=
  decidable_of_iff _ (listsValid_iff plan v a notes).symm

variable {plan : SweepPlan} {v : WalletView} {a : Attempt} {notes : Pool → List Note}
  {l : List Note}

/-- Each of the first notes of a list of the plan is a spendable note of the managed value pool with
a lock class of the attempt, is worth more than 0, and has a position that no note of the result in
the managed value pool has. -/
theorem ListsValid.of_mem_take (h : plan.ListsValid v a notes) (hl : l ∈ plan.lists) {j : Nat}
    {note : Note} (hmem : note ∈ l.take j) :
    (∃ c ∈ a.locks.classes, note ∈ (v plan.pool).notes c) ∧ 0 < note.value ∧
      note.position ∉ (notes plan.pool).map Note.position := by
  have hnote := List.mem_of_mem_take hmem
  exact ⟨h.spendable l hl note hnote, h.positive l hl note hnote, h.notInResult l hl note hnote⟩

/-! ## The conditions of a sweep plan on a layout -/

/-- The conditions of a sweep plan on the layout of a candidate. The argument `plan` is the sweep
plan, `Lu` is the layout of the unswept proposal, and `L` is the layout of the candidate. Write `x`
for the managed value pool `plan.pool`. The structure holds three facts:

* the bundle of `x` in `L` has at most `plan.maxActions` logical actions, with its padding;
* for every value pool `y` other than `x`, the bundle of `y` in `L` has the spends and the real
  outputs of the bundle of `y` in `Lu`;
* the transparent part of `L` is the transparent part of `Lu`.

For two layouts in one layout context and one context of the rules, every value pool other than `x`
then also has the same number of change outputs as in the unswept proposal, and each bundle other
than that of `x` has all the numbers of the unswept proposal
(`SweepPlan.LayoutHolds.changeCountIn_eq`, `SweepPlan.LayoutHolds.shielded_eq`). -/
structure LayoutHolds (plan : SweepPlan) (Lu L : TransactionLayout) : Prop where
  /-- The bundle of the managed value pool has at most the logical actions of the plan. -/
  actionsLe : (L.shielded plan.pool).logicalActions ≤ plan.maxActions
  /-- Every other bundle has the spends and the real outputs of the unswept proposal. -/
  otherBundles : ∀ y, y ≠ plan.pool →
    (L.shielded y).spends = (Lu.shielded y).spends ∧
      (L.shielded y).realOutputs = (Lu.shielded y).realOutputs
  /-- The transparent part is the transparent part of the unswept proposal. -/
  transparentPart : L.transparent = Lu.transparent

/-- `SweepPlan.LayoutHolds` holds exactly when its three facts hold. -/
theorem layoutHolds_iff (plan : SweepPlan) (Lu L : TransactionLayout) :
    plan.LayoutHolds Lu L ↔
      ((L.shielded plan.pool).logicalActions ≤ plan.maxActions ∧
        (∀ y, y ≠ plan.pool →
          (L.shielded y).spends = (Lu.shielded y).spends ∧
            (L.shielded y).realOutputs = (Lu.shielded y).realOutputs) ∧
        L.transparent = Lu.transparent) :=
  ⟨fun h => ⟨h.actionsLe, h.otherBundles, h.transparentPart⟩, fun ⟨h1, h2, h3⟩ => ⟨h1, h2, h3⟩⟩

/-- `SweepPlan.LayoutHolds` is decidable. -/
instance (plan : SweepPlan) (Lu L : TransactionLayout) : Decidable (plan.LayoutHolds Lu L) :=
  decidable_of_iff _ (layoutHolds_iff plan Lu L).symm

variable {lctx : LayoutContext} {ctx : RuleContext} {mu m : ChangeMode}
  {counts counts' : SpendCounts}

/-- The source classes under the conditions of the plan. Let the conditions of the plan hold for two
layouts in one layout context `lctx` and one context of the rules `ctx`, and let the managed value
pool be a source value pool for both spend counts or for neither. Then the two spend counts have the
same source classes. -/
theorem LayoutHolds.sameSources
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts'))
    (hpool : 0 < counts (.notes plan.pool) ↔ 0 < counts' (.notes plan.pool)) :
    SameSources counts counts' := by
  refine InputClass.of_notes_of_transparent (fun y => ?_) fun t => ?_
  · by_cases hy : y = plan.pool
    · rw [hy]
      exact hpool
    · have hs := (h.otherBundles y hy).1
      rw [LayoutContext.layout_spends, LayoutContext.layout_spends] at hs
      rw [hs]
  · have hs := congrFun (congrArg TransparentLayout.inputs h.transparentPart) t
    rw [LayoutContext.layout_transparent_inputs, LayoutContext.layout_transparent_inputs] at hs
    rw [hs]

/-- The other bundles are those of the unswept proposal. Let the conditions of the plan hold for two
layouts in one layout context `lctx` and one context of the rules `ctx`, and let the managed value
pool be a source value pool for both spend counts or for neither. Then for every value pool `y`
other than the managed value pool, the bundle of `y` in the layout of the candidate is the bundle of
`y` in the layout of the unswept proposal: the same spends, real outputs, dummy outputs, logical
actions and ZIP 218 number. -/
theorem LayoutHolds.shielded_eq
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts'))
    (hpool : 0 < counts (.notes plan.pool) ↔ 0 < counts' (.notes plan.pool))
    {y : Pool} (hy : y ≠ plan.pool) :
    (lctx.layout ctx m counts').shielded y = (lctx.layout ctx mu counts).shielded y := by
  obtain ⟨hs, ho⟩ := h.otherBundles y hy
  exact LayoutContext.layout_shielded_eq_of_spends_eq lctx ctx (h.sameSources hpool) hs ho

/-- The change outputs outside the managed value pool. Let the conditions of the plan hold for two
layouts in one layout context `lctx` and one context of the rules `ctx`, in the change mode `mu` of
the unswept proposal and the change mode `m` of the candidate. Then every value pool `y` other than
the managed value pool has as many change outputs in `m` as in `mu` (`changeCountIn`). -/
theorem LayoutHolds.changeCountIn_eq
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts')) {y : Pool}
    (hy : y ≠ plan.pool) : changeCountIn m.destination y = changeCountIn mu.destination y :=
  (LayoutContext.realOutputs_eq_iff_changeCountIn_eq lctx ctx mu m counts counts' y).mp
    (h.otherBundles y hy).2

/-- The change outside the managed value pool. Under the hypotheses of
`SweepPlan.LayoutHolds.changeCountIn_eq`, let `y` be a value pool other than the managed value
pool. Then the change of `m` goes to `y` exactly when the change of `mu` goes to `y`, and then `m`
and `mu` have the same number of change outputs. -/
theorem LayoutHolds.changePool_eq_some_iff
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts')) {y : Pool}
    (hy : y ≠ plan.pool) :
    (changePool m.destination = some y ↔ changePool mu.destination = some y) ∧
      (changePool m.destination = some y →
        changeCount m.destination = changeCount mu.destination) := by
  have hc := h.changeCountIn_eq hy
  refine ⟨?_, fun hm => ?_⟩
  · rw [← changeCountIn_pos_iff, hc, changeCountIn_pos_iff]
  · have hmu : changePool mu.destination = some y := by
      rw [← changeCountIn_pos_iff, ← hc, changeCountIn_pos_iff]
      exact hm
    rw [← changeCountIn_of_eq hm, ← changeCountIn_of_eq hmu, hc]

/-- The total logical actions under the conditions of the plan. Let the conditions of the plan hold
for two layouts in one layout context `lctx` and one context of the rules `ctx`, the layout `Lu` of
the unswept proposal in `mu` and the layout `L` of the candidate in `m`. Let the managed value pool
be a source value pool for both spend counts or for neither. Write `A_u` for the logical actions of
the bundle of the managed value pool in `Lu`. Then the total logical actions of `L` are at most
those of `Lu` plus `plan.maxActions - A_u` if `A_u < plan.maxActions`, and at most those of `Lu`
otherwise: `plan.maxActions - A_u` is a subtraction of natural numbers. With
`plan.maxActions < A_u`, `L` can have fewer logical actions than `Lu`. The bound holds under every
fee rule `rule`. The hypothesis on the plan holds for the layout of a part of a list that the wallet
keeps (`SearchContext.sweep_layoutHolds`). When the wallet keeps no part, the proposal is the
unswept proposal, whose bundle of the managed value pool can have more logical actions than
`plan.maxActions`. -/
theorem LayoutHolds.totalLogicalActions_le
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts'))
    (hpool : 0 < counts (.notes plan.pool) ↔ 0 < counts' (.notes plan.pool))
    (rule : FeeRule) :
    (lctx.layout ctx m counts').totalLogicalActions rule ≤
      (lctx.layout ctx mu counts).totalLogicalActions rule +
        (plan.maxActions - ((lctx.layout ctx mu counts).shielded plan.pool).logicalActions) := by
  have hle := h.actionsLe
  unfold TransactionLayout.totalLogicalActions TransactionLayout.logicalActions
  rw [h.transparentPart, sumPools_eq_add_sumExcept _ plan.pool,
    sumPools_eq_add_sumExcept _ plan.pool,
    sumExcept_congr (fun y hy => congrArg BundleLayout.logicalActions (h.shielded_eq hpool hy))]
  omega

/-- The rise of the mode fee under the conditions of the plan. Under the hypotheses of
`SweepPlan.LayoutHolds.totalLogicalActions_le`, for every fee rule `rule`, the mode fee of `m` for
`counts'` is at most the mode fee of `mu` for `counts` plus `plan.maxActions - A_u` times the floor
of `rule` (`FeeRule.floor`), with the subtraction of natural numbers of that theorem: the mode fee
does not rise when `plan.maxActions ≤ A_u`. With `plan.maxActions < A_u` the mode fee need not fall.
Under the ZIP 317 fee rule the floor is the marginal fee, and under a fixed fee the floor is 0, so
that the mode fee does not rise. -/
theorem LayoutHolds.modeFeeUnder_le
    (h : plan.LayoutHolds (lctx.layout ctx mu counts) (lctx.layout ctx m counts'))
    (hpool : 0 < counts (.notes plan.pool) ↔ 0 < counts' (.notes plan.pool))
    (rule : FeeRule) :
    lctx.modeFeeUnder rule ctx m counts' ≤
      lctx.modeFeeUnder rule ctx mu counts +
        (plan.maxActions - ((lctx.layout ctx mu counts).shielded plan.pool).logicalActions) *
          rule.floor :=
  FeeRule.fee_le_add_floor (h.totalLogicalActions_le hpool rule) rule

end SweepPlan

/-! ## The amount above the mode fee -/

/-- The amount that a transaction pays above its mode fee is at most that of another transaction.
The amount that a transaction pays above its mode fee is the fee that the transaction pays less its
mode fee: the mode fee of its change mode for its spend counts. The argument `b` is the balance of
the first transaction, `F` is its mode fee, `bu` is the balance of the second transaction, and `Fu`
is its mode fee. The proposition is `b.feePaid.val + Fu ≤ bu.feePaid.val + F`. It compares the two
differences `b.feePaid.val - F` and `bu.feePaid.val - Fu` exactly, as integers. It equals the
comparison of the two differences as natural numbers whenever each balance pays at least its mode
fee. The two comparisons can differ in general. For example, with `b.feePaid.val = 2`, `F = 2`,
`bu.feePaid.val = 1` and `Fu = 2`, both differences of natural numbers are 0, and the proposition is
false: `4 ≤ 3` does not hold. -/
def TransactionBalance.ExcessAtMost (b : TransactionBalance) (F : Nat) (bu : TransactionBalance)
    (Fu : Nat) : Prop :=
  b.feePaid.val + Fu ≤ bu.feePaid.val + F

/-- `TransactionBalance.ExcessAtMost` is decidable. -/
instance (b : TransactionBalance) (F : Nat) (bu : TransactionBalance) (Fu : Nat) :
    Decidable (b.ExcessAtMost F bu Fu) :=
  inferInstanceAs (Decidable (b.feePaid.val + Fu ≤ bu.feePaid.val + F))

end InputSelection
