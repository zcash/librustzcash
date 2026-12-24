import InputSelection.Evaluation

/-!
# Lists of change modes with splits

This module defines a list with splits (`ListWithSplits`): the list of change modes that the change
strategy returns when it is asked for splits, compared with the list `base` that it returns when it
is asked for one change output. The change modes of a list with splits that are not splits are the
change modes of `base`, in the same order. Directly before the change mode of `base` with a change
target, the list can have splits with that change target, in decreasing number of change outputs.
The list has no other change mode. The order of the splits is `SplitsDescend`: each of them is
directly followed by a change mode with the same change target and fewer change outputs
(`ChangeMode.StepsDown`).

The module has these theorems:

* a list without a split is a list with splits for itself (`listWithSplits_self`), so under the
  guarantees the list of an attempt is a list with splits for itself
  (`SearchContext.listWithSplits_changeModes`);
* no change mode of `base` is a split, and a change mode of a list with splits that is not a split
  is a change mode of `base` (`ListWithSplits.not_isSplit_of_mem_base`,
  `ListWithSplits.mem_base_of_not_isSplit`), and every change mode of `base` is in the list with
  splits (`ListWithSplits.mem_of_mem_base`);
* after a split comes the change mode of `base` with its change target
  (`ListWithSplits.exists_after`), so every change mode of a list with splits has the change target
  of a change mode of `base` (`ListWithSplits.exists_target`);
* rule V3 in the rule context of an attempt holds for every change mode of a list with splits for
  the list of the attempt (`SearchContext.ruleV3_of_mem_listWithSplits`);
* for a split within the limits, the change mode of `base` after it with the same change target is
  within the limits, and the surplus in the split is at most the surplus in that change mode
  (`SearchContext.exists_after_passesLimitTest`).

`ListWithSplits` has no condition on the least values of a split. The theorems that compare a change
mode that is not a split with a change mode with the same change target are in the modules of their
subjects. Rule V3 depends on the change target alone (`ruleV3_iff_of_target_eq`). The mode fee of
the change mode that is not a split is at most the mode fee of the other change mode
(`LayoutContext.modeFeeUnder_le_of_target_eq`), and its surplus is at least the surplus in the other
change mode (`RuleContext.surplus_le_of_target_eq`). If the layout in the other change mode is
within the limits, then the layout in the change mode that is not a split is within the limits
(`Limits.withinLimits_of_target_eq`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The order of the splits -/

/-- A change mode and the change mode directly after it in a list. The argument `m` is the change
mode, and `next?` is the change mode directly after `m`, or `none` when `m` is the last change mode
of the list. The proposition holds when `m` is not a split, or when `next?` is a change mode `next`
with `next.target = m.target` and with fewer change outputs than `m`:
`changeCount next.destination < changeCount m.destination`. -/
def ChangeMode.StepsDown (m : ChangeMode) : Option ChangeMode → Prop
  | none => ¬ m.IsSplit
  | some next =>
    ¬ m.IsSplit ∨
      (next.target = m.target ∧ changeCount next.destination < changeCount m.destination)

/-- `ChangeMode.StepsDown` is decidable. The instance is defined by cases on the change mode after
`m`, so `decide` can evaluate it. -/
instance ChangeMode.instDecidableStepsDown (m : ChangeMode) :
    (next? : Option ChangeMode) → Decidable (m.StepsDown next?)
  | none => inferInstanceAs (Decidable (¬ m.IsSplit))
  | some next =>
    inferInstanceAs (Decidable (¬ m.IsSplit ∨
      (next.target = m.target ∧ changeCount next.destination < changeCount m.destination)))

/-- A change mode that is not a split satisfies `ChangeMode.StepsDown` for every change mode after
it. -/
theorem ChangeMode.stepsDown_of_not_isSplit {m : ChangeMode} (h : ¬ m.IsSplit) :
    ∀ next? : Option ChangeMode, m.StepsDown next?
  | none => h
  | some _ => Or.inl h

/-- The splits of a list descend. The argument is the list. The proposition holds when every change
mode `m` of the list satisfies `m.StepsDown` for the change mode directly after it: every split is
directly followed by a change mode with the same change target and fewer change outputs. -/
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

/-- After a split comes a change mode that is not a split and has the same change target. Let
`SplitsDescend (m :: rest)` hold, and let `m` be a split. Then some change mode `m₀` of `rest` is
not a split and `m₀.target = m.target`. -/
theorem exists_not_isSplit : ∀ {m : ChangeMode} {rest : List ChangeMode},
    SplitsDescend (m :: rest) → m.IsSplit →
      ∃ m₀ ∈ rest, ¬ m₀.IsSplit ∧ m₀.target = m.target
  | _, [], h, hm => absurd hm h.1
  | _, next :: _, h, hm => by
    obtain ⟨hstep, hrest⟩ := h
    rcases hstep with hns | ⟨htarget, _⟩
    · exact absurd hm hns
    · by_cases hnext : next.IsSplit
      · obtain ⟨m₀, hmem, hns, ht⟩ := exists_not_isSplit hrest hnext
        exact ⟨m₀, List.mem_cons_of_mem next hmem, hns, ht.trans htarget⟩
      · exact ⟨next, List.mem_cons_self, hnext, htarget⟩

end SplitsDescend

/-! ## Lists with splits -/

/-- A list with splits. The argument `base` is the list of change modes that the change strategy
lists when it is asked for one change output, and `modes` is a list of change modes. The proposition
holds when two conditions hold:

* the change modes of `modes` that are not splits are the change modes of `base`, in the same order:
  `modes.filter (fun m => decide (¬ m.IsSplit)) = base`;
* every split of `modes` is directly followed by a change mode with the same change target and fewer
  change outputs (`SplitsDescend modes`).

So no change mode of `base` is a split. Directly before the change mode of `base` with a change
target, `modes` can have splits with that change target, in decreasing number of change outputs, and
`modes` has no other change mode. The change strategy lists a list with splits for the same inputs
when it is asked for splits. `ListWithSplits` has no condition on the least values of a split. The
condition under which the change strategy lists a split (`ChangeOutputs.Listable`) is a separate
hypothesis of `SearchContext.ProposalSound.dustThreshold_le_of_listable`. -/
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

/-- No change mode of `base` is a split. -/
theorem not_isSplit_of_mem_base (h : ListWithSplits base modes) (hm : m ∈ base) :
    ¬ m.IsSplit := by
  rw [← h.baseModes] at hm
  exact of_decide_eq_true (List.mem_filter.mp hm).2

/-- A change mode of `modes` that is not a split is a change mode of `base`. -/
theorem mem_base_of_not_isSplit (h : ListWithSplits base modes) (hm : m ∈ modes)
    (hns : ¬ m.IsSplit) : m ∈ base := by
  rw [← h.baseModes]
  exact List.mem_filter.mpr ⟨hm, decide_eq_true hns⟩

/-- Every change mode of `base` is a change mode of `modes`. -/
theorem mem_of_mem_base (h : ListWithSplits base modes) (hm : m ∈ base) : m ∈ modes := by
  rw [← h.baseModes] at hm
  exact (List.mem_filter.mp hm).1

/-- After a split comes the change mode of `base` with its change target. If
`modes = pre ++ m :: post` and `m` is a split, then some change mode `m₀` of `post` is a change mode
of `base` with `m₀.target = m.target`. -/
theorem exists_after (h : ListWithSplits base modes) {pre post : List ChangeMode}
    (hl : modes = pre ++ m :: post) (hsplit : m.IsSplit) :
    ∃ m₀ ∈ post, m₀ ∈ base ∧ m₀.target = m.target := by
  have hdesc := h.splitsDescend
  rw [hl] at hdesc
  obtain ⟨m₀, hmem, hns, ht⟩ := (SplitsDescend.of_append hdesc).exists_not_isSplit hsplit
  have hmodes : m₀ ∈ modes := by
    rw [hl]
    exact List.mem_append_right pre (List.mem_cons_of_mem m hmem)
  exact ⟨m₀, hmem, h.mem_base_of_not_isSplit hmodes hns, ht⟩

/-- Every change mode of `modes` has the change target of a change mode of `base`: if `m ∈ modes`,
then some change mode `m₀` of `base` has `m₀.target = m.target`. -/
theorem exists_target (h : ListWithSplits base modes) (hm : m ∈ modes) :
    ∃ m₀ ∈ base, m₀.target = m.target := by
  by_cases hsplit : m.IsSplit
  · obtain ⟨pre, post, hl⟩ := List.append_of_mem hm
    obtain ⟨m₀, _, hbase, ht⟩ := h.exists_after hl hsplit
    exact ⟨m₀, hbase, ht⟩
  · exact ⟨m, h.mem_base_of_not_isSplit hm hsplit, rfl⟩

end ListWithSplits

/-! ## The lists of an attempt -/

namespace SearchContext

/-- Under the guarantees, the list of the change strategy for an attempt is a list with splits for
itself. -/
theorem listWithSplits_changeModes {sc : SearchContext} (hg : sc.Guarantees) (a : Attempt) :
    ListWithSplits (sc.changeModes a.kind a.sources) (sc.changeModes a.kind a.sources) :=
  listWithSplits_self (hg.noListedSplit a.kind a.sources)

/-- Rule V3 for a change mode of a list with splits. Let `modes` be a list with splits for the list
of the change strategy for the attempt `a`, let the candidate `c` have the source value pools of
`a`, and let `m` be a change mode of `modes`. Then rule V3 holds for `c` and `m` in the rule context
of `a`. -/
theorem ruleV3_of_mem_listWithSplits {sc : SearchContext} {a : Attempt} {c : Candidate}
    {modes : List ChangeMode} {m : ChangeMode}
    (hmodes : ListWithSplits (sc.changeModes a.kind a.sources) modes)
    (hc : c.sources = a.sources) (hm : m ∈ modes) : RuleV3 (sc.attemptContext a) c m := by
  obtain ⟨m₀, hm₀, ht⟩ := hmodes.exists_target hm
  exact (ruleV3_iff_of_target_eq ht.symm (sc.attemptContext a) c).mpr
    ((sc.ruleV3_attemptContext_iff hc m₀).mpr ⟨m₀, hm₀, rfl⟩)

/-- The change mode that is not a split after a split, within the limits. Let `modes` be a list with
splits for `base`, let `modes` be `pre ++ m :: post`, let `m` be a split, and let the size estimate
satisfy `EstimateMonotone`. If the candidate `c` passes the limit test in `m`, then some change mode
`m₀` of `post` is a change mode of `base` with `m₀.target = m.target`; `c` passes the limit test in
`m₀`; and the surplus of `c` in `m` is at most the surplus of `c` in `m₀`, in the rule context of
`a`. -/
theorem exists_after_passesLimitTest {sc : SearchContext} {a : Attempt} {c : Candidate}
    {base modes pre post : List ChangeMode} {m : ChangeMode} (hmodes : ListWithSplits base modes)
    (hl : modes = pre ++ m :: post) (hsplit : m.IsSplit)
    (hmono : sc.layout.EstimateMonotone) (hlim : sc.PassesLimitTest a c m) :
    ∃ m₀ ∈ post, m₀ ∈ base ∧ m₀.target = m.target ∧ sc.PassesLimitTest a c m₀ ∧
      (sc.attemptContext a).surplus c m ≤ (sc.attemptContext a).surplus c m₀ := by
  obtain ⟨m₀, hpost, hbase, ht⟩ := hmodes.exists_after hl hsplit
  have hns := hmodes.not_isSplit_of_mem_base hbase
  exact ⟨m₀, hpost, hbase, ht, Limits.withinLimits_of_target_eq hmono hns ht.symm hlim,
    RuleContext.surplus_le_of_target_eq (sc.ruleContext_hasModeFee a.kind) hns ht.symm c⟩

end SearchContext

end InputSelection
