import InputSelection.Evaluation

/-!
# Lists of change modes with splits

This module defines a list with splits (`ListWithSplits`): the list of change modes that the change
strategy returns when it is asked for splits, compared with the list `base` that it returns when it
is asked for one change output. The change modes of a list with splits that are not splits are the
change modes of `base`, in the same order. Directly before one change output in a value pool, the
list can have splits in that value pool, in decreasing number of change outputs. The list has no
other change mode. The order of the splits is `SplitsDescend`: each of them is directly followed by
a change mode in the same value pool with fewer change outputs (`ChangeMode.StepsDown`).

The module has these theorems:

* a list without a split is a list with splits for itself (`listWithSplits_self`), so under the
  guarantees the list of an attempt is a list with splits for itself
  (`SearchContext.listWithSplits_changeModes`);
* a change mode of a list with splits that is not a split is a change mode of `base`
  (`ListWithSplits.mem_base_of_not_isSplit`), and every change mode of `base` is in the list with
  splits (`ListWithSplits.mem_of_mem_base`);
* after a split comes the change mode of `base` with one change output in its value pool
  (`ListWithSplits.withoutSplit_mem_after`), so every change mode of a list with splits, without its
  split, is a change mode of `base` (`ListWithSplits.withoutSplit_mem_base`);
* rule V3 in the rule context of an attempt holds for every change mode of a list with splits for
  the list of the attempt (`SearchContext.ruleV3_of_mem_listWithSplits`);
* for a split within the limits, the change mode of `base` after it with one change output in its
  value pool is within the limits, and the surplus in the split is at most the surplus in that
  change mode (`SearchContext.withoutSplit_after_passesLimitTest`).

`ListWithSplits` has no condition on the least values of a split, beyond that of a split itself:
each least value is positive (`Split.leastValues_pos`). The theorems that compare a change mode `m`
with the change mode without a split (`ChangeMode.withoutSplit`) are in the modules of their
subjects. Rule V3 for `m` is membership of `m.withoutSplit` in the list of the change strategy
(`RuleV3`). The mode fee of `m.withoutSplit` is at most the mode fee of `m`
(`LayoutContext.modeFeeUnder_withoutSplit_le`), and the surplus in `m.withoutSplit` is at least the
surplus in `m` (`RuleContext.surplus_le_surplus_withoutSplit`). If the layout in `m` is within the
limits, then the layout in `m.withoutSplit` is within the limits
(`Limits.withinLimits_withoutSplit`).

A list with splits keeps the successors of the list without splits (`ListWithSplits.successor_mem`).
No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The order of the splits -/

/-- A change mode and the change mode directly after it in a list. The argument `m` is the change
mode, and `next?` is the change mode directly after `m`, or `none` when `m` is the last change mode
of the list. The proposition holds when `m` is not a split, or when `next?` is a change mode `next`
with `next.withoutSplit = m.withoutSplit` and with fewer change outputs than `m`:
`changeCount next.destination < changeCount m.destination`. -/
def ChangeMode.StepsDown (m : ChangeMode) : Option ChangeMode → Prop
  | none => ¬ m.IsSplit
  | some next =>
    ¬ m.IsSplit ∨
      (next.withoutSplit = m.withoutSplit ∧
        changeCount next.destination < changeCount m.destination)

/-- `ChangeMode.StepsDown` is decidable. The instance is defined by cases on the change mode after
`m`, so `decide` can evaluate it. -/
instance ChangeMode.instDecidableStepsDown (m : ChangeMode) :
    (next? : Option ChangeMode) → Decidable (m.StepsDown next?)
  | none => inferInstanceAs (Decidable (¬ m.IsSplit))
  | some next =>
    inferInstanceAs (Decidable (¬ m.IsSplit ∨
      (next.withoutSplit = m.withoutSplit ∧
        changeCount next.destination < changeCount m.destination)))

/-- A change mode that is not a split satisfies `ChangeMode.StepsDown` for every change mode after
it. -/
theorem ChangeMode.stepsDown_of_not_isSplit {m : ChangeMode} (h : ¬ m.IsSplit) :
    ∀ next? : Option ChangeMode, m.StepsDown next?
  | none => h
  | some _ => Or.inl h

/-- The splits of a list descend. The argument is the list. The proposition holds when every change
mode `m` of the list satisfies `m.StepsDown` for the change mode directly after it: every split is
directly followed by a change mode in the same value pool with fewer change outputs. -/
def SplitsDescend : List ChangeMode → Prop
  | [] => True
  | m :: rest => m.StepsDown rest.head? ∧ SplitsDescend rest

/-- `SplitsDescend` is decidable. The instance is defined by recursion on the list, so `decide` can
evaluate it. -/
instance instDecidableSplitsDescend : (l : List ChangeMode) → Decidable (SplitsDescend l)
  | [] => instDecidableTrue
  | m :: rest =>
    @instDecidableAnd _ _ (m.instDecidableStepsDown rest.head?) (instDecidableSplitsDescend rest)

namespace SplitsDescend

/-- If `SplitsDescend (pre ++ l)` holds, then `SplitsDescend l` holds. -/
theorem of_append : ∀ {pre l : List ChangeMode}, SplitsDescend (pre ++ l) → SplitsDescend l
  | [], _, h => h
  | _ :: _, _, h => of_append h.2

/-- A list without a split satisfies `SplitsDescend`. -/
theorem of_forall_not_isSplit : ∀ {l : List ChangeMode}, (∀ m ∈ l, ¬ m.IsSplit) →
    SplitsDescend l
  | [], _ => trivial
  | m :: rest, h =>
    ⟨ChangeMode.stepsDown_of_not_isSplit (h m List.mem_cons_self) rest.head?,
      of_forall_not_isSplit fun m' hm' => h m' (List.mem_cons_of_mem m hm')⟩

/-- After a split comes one change output in its value pool. Let `SplitsDescend (m :: rest)` hold,
and let `m` be a split. Then `m.withoutSplit` is in `rest`. -/
theorem withoutSplit_mem : ∀ {m : ChangeMode} {rest : List ChangeMode},
    SplitsDescend (m :: rest) → m.IsSplit → m.withoutSplit ∈ rest
  | _, [], h, hm => absurd hm h.1
  | _, next :: _, h, hm => by
    obtain ⟨hstep, hrest⟩ := h
    rcases hstep with hns | ⟨heq, _⟩
    · exact absurd hm hns
    · rw [← heq]
      by_cases hnext : next.IsSplit
      · exact List.mem_cons_of_mem next (withoutSplit_mem hrest hnext)
      · rw [ChangeMode.withoutSplit_eq_self hnext]
        exact List.mem_cons_self

end SplitsDescend

/-! ## Lists with splits -/

/-- A list with splits. The argument `base` is the list of change modes that the change strategy
lists when it is asked for one change output, and `modes` is a list of change modes. The proposition
holds when two conditions hold:

* the change modes of `modes` that are not splits are the change modes of `base`, in the same order:
  `modes.filter (fun m => decide (¬ m.IsSplit)) = base`;
* every split of `modes` is directly followed by a change mode in the same value pool with fewer
  change outputs (`SplitsDescend modes`).

So no change mode of `base` is a split. Directly before one change output in a value pool, `modes`
can have splits in that value pool, in decreasing number of change outputs, and `modes` has no other
change mode. The change strategy lists a list with splits for the same inputs when it is asked for
splits. `ListWithSplits` has no condition on the least values of a split, beyond that of a split
itself (`Split.leastValues_pos`). The condition under which the change strategy lists a split
(`ChangeOutputs.Listable`) is a separate hypothesis of
`SearchContext.ProposalSound.dustThreshold_le_of_listable`. -/
structure ListWithSplits (base modes : List ChangeMode) : Prop where
  /-- The change modes of `modes` that are not splits are `base`, in the same order. -/
  baseModes : modes.filter (fun m => decide (¬ m.IsSplit)) = base
  /-- The splits of `modes` descend. -/
  splitsDescend : SplitsDescend modes

/-- `ListWithSplits base modes` holds exactly when its two conditions hold. -/
theorem listWithSplits_iff (base modes : List ChangeMode) :
    ListWithSplits base modes ↔
      (modes.filter (fun m => decide (¬ m.IsSplit)) = base ∧ SplitsDescend modes) :=
  ⟨fun h => ⟨h.baseModes, h.splitsDescend⟩, fun ⟨h1, h2⟩ => ⟨h1, h2⟩⟩

/-- `ListWithSplits` is decidable. -/
instance (base modes : List ChangeMode) : Decidable (ListWithSplits base modes) :=
  decidable_of_iff _ (listWithSplits_iff base modes).symm

/-- A list without a split is a list with splits for itself. -/
theorem listWithSplits_self {base : List ChangeMode} (h : ∀ m ∈ base, ¬ m.IsSplit) :
    ListWithSplits base base where
  baseModes := List.filter_eq_self.mpr fun m hm => decide_eq_true (h m hm)
  splitsDescend := SplitsDescend.of_forall_not_isSplit h

namespace ListWithSplits

variable {base modes : List ChangeMode} {m : ChangeMode}

/-- A change mode of `modes` that is not a split is a change mode of `base`. -/
theorem mem_base_of_not_isSplit (h : ListWithSplits base modes) (hm : m ∈ modes)
    (hns : ¬ m.IsSplit) : m ∈ base := by
  rw [← h.baseModes]
  exact List.mem_filter.mpr ⟨hm, decide_eq_true hns⟩

/-- Every change mode of `base` is a change mode of `modes`. -/
theorem mem_of_mem_base (h : ListWithSplits base modes) (hm : m ∈ base) : m ∈ modes := by
  rw [← h.baseModes] at hm
  exact (List.mem_filter.mp hm).1

/-- After a split comes one change output in its value pool, a change mode of `base`. If
`modes = pre ++ m :: post` and `m` is a split, then `m.withoutSplit` is a change mode of `post` and
of `base`. -/
theorem withoutSplit_mem_after (h : ListWithSplits base modes) {pre post : List ChangeMode}
    (hl : modes = pre ++ m :: post) (hsplit : m.IsSplit) :
    m.withoutSplit ∈ post ∧ m.withoutSplit ∈ base := by
  have hdesc := h.splitsDescend
  rw [hl] at hdesc
  have hpost := (SplitsDescend.of_append hdesc).withoutSplit_mem hsplit
  refine ⟨hpost, h.mem_base_of_not_isSplit ?_ m.not_isSplit_withoutSplit⟩
  rw [hl]
  exact List.mem_append_right pre (List.mem_cons_of_mem m hpost)

/-- Every change mode of `modes` without its split is a change mode of `base`: if `m ∈ modes`, then
`m.withoutSplit ∈ base`. -/
theorem withoutSplit_mem_base (h : ListWithSplits base modes) (hm : m ∈ modes) :
    m.withoutSplit ∈ base := by
  by_cases hsplit : m.IsSplit
  · obtain ⟨pre, post, hl⟩ := List.append_of_mem hm
    exact (h.withoutSplit_mem_after hl hsplit).2
  · rw [ChangeMode.withoutSplit_eq_self hsplit]
    exact h.mem_base_of_not_isSplit hm hsplit

/-- A list with splits keeps the successors of the list without splits. Let `base` be a list without
splits (`BaseList`), and let `m` be a change mode of `modes` with the successor `s`. Then `m` is in
`base` with `s.toMode` directly after it, and `s.toMode` is a change mode of `modes`. A split that
stands between the two in `modes` is not the successor. -/
theorem successor_mem (h : ListWithSplits base modes) (hbase : BaseList base) (hm : m ∈ modes)
    {s : Successor} (hs : m.successor? = some s) :
    ∃ pre post, base = pre ++ m :: s.toMode :: post ∧ s.toMode ∈ modes := by
  have hns : ¬ m.IsSplit := fun hsplit => by
    obtain ⟨x, sp, heq⟩ := hsplit.exists_eq
    rw [heq] at hs
    nomatch hs
  obtain ⟨pre, post, hl⟩ := List.append_of_mem (h.mem_base_of_not_isSplit hm hns)
  obtain ⟨post', hpost⟩ := List.head?_eq_some_iff.mp (hbase.successorsFollow.head?_eq hl hs)
  rw [hpost] at hl
  refine ⟨pre, post', hl, h.mem_of_mem_base ?_⟩
  rw [hl]
  exact List.mem_append_right pre (List.mem_cons_of_mem m List.mem_cons_self)

end ListWithSplits

/-! ## The lists of an attempt -/

namespace SearchContext

/-- Under the guarantees, the list of the change strategy for an attempt is a list with splits for
itself. -/
theorem listWithSplits_changeModes {sc : SearchContext} (hg : sc.Guarantees) (a : Attempt) :
    ListWithSplits (sc.listedModes a.kind a.sourceSummary)
      (sc.listedModes a.kind a.sourceSummary) :=
  listWithSplits_self (hg.baseLists a.kind a.sourceSummary).noSplit

/-- Rule V3 for a change mode of a list with splits. Let `modes` be a list with splits for the list
of the change strategy for the attempt `a`, let the candidate `c` have the source summary of `a`,
and let `m` be a change mode of `modes`. Then rule V3 holds for `c` and `m` in the rule context of
`a`. -/
theorem ruleV3_of_mem_listWithSplits {sc : SearchContext} {a : Attempt} {c : Candidate}
    {modes : List ChangeMode} {m : ChangeMode}
    (hmodes : ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes)
    (hc : c.sourceSummary = a.sourceSummary) (hm : m ∈ modes) :
    RuleV3 (sc.attemptContext a) c m := by
  exact (sc.ruleV3_attemptContext_iff hc m).mpr (hmodes.withoutSplit_mem_base hm)

/-- The change mode without the split after a split, within the limits. Let `modes` be a list with
splits for `base`, let `modes` be `pre ++ m :: post`, let `m` be a split, and let the size estimate
satisfy `EstimateMonotone`. If the candidate `c` passes the limit test in `m`, then `m.withoutSplit`
is a change mode of `post` and of `base`; `c` passes the limit test in `m.withoutSplit`; and the
surplus of `c` in `m` is at most the surplus of `c` in `m.withoutSplit`, in the rule context of
`a`. -/
theorem withoutSplit_after_passesLimitTest {sc : SearchContext} {a : Attempt} {c : Candidate}
    {base modes pre post : List ChangeMode} {m : ChangeMode} (hmodes : ListWithSplits base modes)
    (hl : modes = pre ++ m :: post) (hsplit : m.IsSplit)
    (hmono : sc.layout.EstimateMonotone) (hlim : sc.PassesLimitTest a c m) :
    m.withoutSplit ∈ post ∧ m.withoutSplit ∈ base ∧ sc.PassesLimitTest a c m.withoutSplit ∧
      (sc.attemptContext a).surplus c m ≤ (sc.attemptContext a).surplus c m.withoutSplit := by
  obtain ⟨hpost, hbase⟩ := hmodes.withoutSplit_mem_after hl hsplit
  exact ⟨hpost, hbase, Limits.withinLimits_withoutSplit hmono hlim,
    RuleContext.surplus_le_surplus_withoutSplit (sc.ruleContext_hasModeFee a.kind) c m⟩

end SearchContext

end InputSelection
