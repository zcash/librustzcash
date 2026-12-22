import InputSelection.Evaluation

/-!
# Lists of change modes with splits

This module defines a list with splits (`ListWithSplits`): the list of change modes that the change
strategy returns when it is asked for change modes with two or more change outputs, compared with
the list `base` that it returns when it is asked for one change output. The change modes of a list
with splits with one change output are the change modes of `base`, in the same order. Directly
before the change mode of `base` with a change target, the list can have change modes with two or
more change outputs and that change target, in decreasing number of change outputs. The list has no
other change mode. The order of the change modes with two or more change outputs is
`SplitsDescend`: each of them is directly followed by a change mode with the same change target and
fewer change outputs (`ChangeMode.StepsDown`).

The module has these theorems:

* a list in which every change mode has one change output is a list with splits for itself
  (`listWithSplits_self`), so under the guarantees the list of an attempt is a list with splits for
  itself (`SearchContext.listWithSplits_changeModes`);
* the change modes of `base` have one change output, and a change mode of a list with splits with
  one change output is a change mode of `base` (`ListWithSplits.isOneOutput_of_mem_base`,
  `ListWithSplits.mem_base_of_isOneOutput`), and every change mode of `base` is in the list with
  splits (`ListWithSplits.mem_of_mem_base`);
* after a change mode with two or more change outputs comes the change mode of `base` with its
  change target (`ListWithSplits.exists_after`), so every change mode of a list with splits has the
  change target of a change mode of `base` (`ListWithSplits.exists_target`);
* rule V3 in the rule context of an attempt holds for every change mode of a list with splits for
  the list of the attempt (`SearchContext.ruleV3_of_mem_listWithSplits`);
* for a split within the limits, the change mode of `base` after it with the same change target is
  within the limits, and the surplus in the split is at most the surplus in that change mode
  (`SearchContext.exists_after_passesLimitTest`).

`ListWithSplits` has no condition on the least values of a split. The theorems
that compare a change mode with one change output with a change mode with the same change target
are in the modules of their subjects. Rule V3 depends on the change target alone
(`ruleV3_iff_of_target_eq`). The mode fee with one change output is at most the mode fee of the
other change mode (`LayoutContext.modeFeeUnder_le_of_target_eq`), and the surplus with one change
output is at least the surplus in the other change mode (`RuleContext.surplus_le_of_target_eq`). If
the layout in the other change mode is within the limits, then the layout with one change output is
within the limits (`Limits.withinLimits_of_target_eq`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The order of the change modes with two or more change outputs -/

/-- A change mode and the change mode directly after it in a list. The argument `m` is the change
mode, and `next?` is the change mode directly after `m`, or `none` when `m` is the last change mode
of the list. The proposition holds when `m` has one change output, or when `next?` is a change mode
`next` with `next.target = m.target` and with fewer change outputs than `m`:
`changeCount next.destination < changeCount m.destination`. -/
def ChangeMode.StepsDown (m : ChangeMode) : Option ChangeMode → Prop
  | none => m.IsOneOutput
  | some next =>
    m.IsOneOutput ∨
      (next.target = m.target ∧ changeCount next.destination < changeCount m.destination)

/-- `ChangeMode.StepsDown` is decidable. The instance is defined by cases on the change mode after
`m`, so `decide` can evaluate it. -/
instance ChangeMode.instDecidableStepsDown (m : ChangeMode) :
    (next? : Option ChangeMode) → Decidable (m.StepsDown next?)
  | none => inferInstanceAs (Decidable m.IsOneOutput)
  | some next =>
    inferInstanceAs (Decidable (m.IsOneOutput ∨
      (next.target = m.target ∧ changeCount next.destination < changeCount m.destination)))

/-- A change mode with one change output satisfies `ChangeMode.StepsDown` for every change mode
after it. -/
theorem ChangeMode.stepsDown_of_isOneOutput {m : ChangeMode} (h : m.IsOneOutput) :
    ∀ next? : Option ChangeMode, m.StepsDown next?
  | none => h
  | some _ => Or.inl h

/-- The change modes of a list with two or more change outputs descend. The argument is the list.
The proposition holds when every change mode `m` of the list satisfies `m.StepsDown` for the change
mode directly after it: every change mode with two or more change outputs is directly followed by a
change mode with the same change target and fewer change outputs. -/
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

/-- A list in which every change mode has one change output satisfies `SplitsDescend`. -/
theorem of_forall_isOneOutput : ∀ {l : List ChangeMode}, (∀ m ∈ l, m.IsOneOutput) →
    SplitsDescend l
  | [], _ => trivial
  | m :: rest, h =>
    ⟨ChangeMode.stepsDown_of_isOneOutput (h m List.mem_cons_self) rest.head?,
      of_forall_isOneOutput fun m' hm' => h m' (List.mem_cons_of_mem m hm')⟩

/-- After a change mode with two or more change outputs comes a change mode with one change output
and the same change target. Let `SplitsDescend (m :: rest)` hold, and let `m` not have one change
output. Then some change mode `m₀` of `rest` has one change output and `m₀.target = m.target`. -/
theorem exists_oneOutput : ∀ {m : ChangeMode} {rest : List ChangeMode},
    SplitsDescend (m :: rest) → ¬ m.IsOneOutput →
      ∃ m₀ ∈ rest, m₀.IsOneOutput ∧ m₀.target = m.target
  | _, [], h, hm => absurd h.1 hm
  | _, next :: _, h, hm => by
    obtain ⟨hstep, hrest⟩ := h
    rcases hstep with hone | ⟨htarget, _⟩
    · exact absurd hone hm
    · by_cases hnext : next.IsOneOutput
      · exact ⟨next, List.mem_cons_self, hnext, htarget⟩
      · obtain ⟨m₀, hmem, hone, ht⟩ := exists_oneOutput hrest hnext
        exact ⟨m₀, List.mem_cons_of_mem next hmem, hone, ht.trans htarget⟩

end SplitsDescend

/-! ## Lists with splits -/

/-- A list with splits. The argument `base` is the list of change modes that the change strategy
lists when it is asked for one change output, and `modes` is a list of change modes. The proposition
holds when two conditions hold:

* the change modes of `modes` with one change output are the change modes of `base`, in the same
  order: `modes.filter (fun m => decide m.IsOneOutput) = base`;
* every change mode of `modes` with two or more change outputs is directly followed by a change mode
  with the same change target and fewer change outputs (`SplitsDescend modes`).

So the change modes of `base` have one change output each. Directly before the change mode of
`base` with a change target, `modes` can have change modes with that change target and two or more
change outputs, in decreasing number of change outputs, and `modes` has no other change mode. The
change strategy lists a list with splits for the same inputs when it is asked for change modes with
two or more change outputs. `ListWithSplits` has no condition on the least values of a change mode
with two or more change outputs. The condition under which the change strategy lists a split
(`ChangeOutputs.Listable`) is a separate hypothesis of
`SearchContext.ProposalSound.dustThreshold_le_of_listable`. -/
structure ListWithSplits (base modes : List ChangeMode) : Prop where
  /-- The change modes of `modes` with one change output are `base`, in the same order. -/
  oneOutputModes : modes.filter (fun m => decide m.IsOneOutput) = base
  /-- The change modes of `modes` with two or more change outputs descend. -/
  splitsDescend : SplitsDescend modes

/-- `ListWithSplits base modes` holds exactly when its two conditions hold. -/
theorem listWithSplits_iff (base modes : List ChangeMode) :
    ListWithSplits base modes ↔
      (modes.filter (fun m => decide m.IsOneOutput) = base ∧ SplitsDescend modes) :=
  ⟨fun h => ⟨h.oneOutputModes, h.splitsDescend⟩, fun ⟨h1, h2⟩ => ⟨h1, h2⟩⟩

/-- `ListWithSplits` is decidable. -/
instance (base modes : List ChangeMode) : Decidable (ListWithSplits base modes) :=
  decidable_of_iff _ (listWithSplits_iff base modes).symm

/-- A list in which every change mode has one change output is a list with splits for itself. -/
theorem listWithSplits_self {base : List ChangeMode} (h : ∀ m ∈ base, m.IsOneOutput) :
    ListWithSplits base base where
  oneOutputModes := List.filter_eq_self.mpr fun m hm => decide_eq_true (h m hm)
  splitsDescend := SplitsDescend.of_forall_isOneOutput h

namespace ListWithSplits

variable {base modes : List ChangeMode} {m : ChangeMode}

/-- Every change mode of `base` has one change output. -/
theorem isOneOutput_of_mem_base (h : ListWithSplits base modes) (hm : m ∈ base) :
    m.IsOneOutput := by
  rw [← h.oneOutputModes] at hm
  exact of_decide_eq_true (List.mem_filter.mp hm).2

/-- A change mode of `modes` with one change output is a change mode of `base`. -/
theorem mem_base_of_isOneOutput (h : ListWithSplits base modes) (hm : m ∈ modes)
    (hone : m.IsOneOutput) : m ∈ base := by
  rw [← h.oneOutputModes]
  exact List.mem_filter.mpr ⟨hm, decide_eq_true hone⟩

/-- Every change mode of `base` is a change mode of `modes`. -/
theorem mem_of_mem_base (h : ListWithSplits base modes) (hm : m ∈ base) : m ∈ modes := by
  rw [← h.oneOutputModes] at hm
  exact (List.mem_filter.mp hm).1

/-- After a change mode with two or more change outputs comes the change mode of `base` with its
change target. If `modes = pre ++ m :: post` and `m` does not have one change output, then some
change mode `m₀` of `post` is a change mode of `base` with `m₀.target = m.target`. -/
theorem exists_after (h : ListWithSplits base modes) {pre post : List ChangeMode}
    (hl : modes = pre ++ m :: post) (hsplit : ¬ m.IsOneOutput) :
    ∃ m₀ ∈ post, m₀ ∈ base ∧ m₀.target = m.target := by
  have hdesc := h.splitsDescend
  rw [hl] at hdesc
  obtain ⟨m₀, hmem, hone, ht⟩ := (SplitsDescend.of_append hdesc).exists_oneOutput hsplit
  have hmodes : m₀ ∈ modes := by
    rw [hl]
    exact List.mem_append_right pre (List.mem_cons_of_mem m hmem)
  exact ⟨m₀, hmem, h.mem_base_of_isOneOutput hmodes hone, ht⟩

/-- Every change mode of `modes` has the change target of a change mode of `base`: if `m ∈ modes`,
then some change mode `m₀` of `base` has `m₀.target = m.target`. -/
theorem exists_target (h : ListWithSplits base modes) (hm : m ∈ modes) :
    ∃ m₀ ∈ base, m₀.target = m.target := by
  by_cases hone : m.IsOneOutput
  · exact ⟨m, h.mem_base_of_isOneOutput hm hone, rfl⟩
  · obtain ⟨pre, post, hl⟩ := List.append_of_mem hm
    obtain ⟨m₀, _, hbase, ht⟩ := h.exists_after hl hone
    exact ⟨m₀, hbase, ht⟩

end ListWithSplits

/-! ## The lists of an attempt -/

namespace SearchContext

/-- Under the guarantees, the list of the change strategy for an attempt is a list with splits for
itself. -/
theorem listWithSplits_changeModes {sc : SearchContext} (hg : sc.Guarantees) (a : Attempt) :
    ListWithSplits (sc.changeModes a.kind a.sources) (sc.changeModes a.kind a.sources) :=
  listWithSplits_self (hg.oneOutput a.kind a.sources)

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

/-- The change mode with one change output after a split, within the limits. Let `modes` be a list
with splits for `base`, let `modes` be `pre ++ m :: post`, let `m` not have one change output, and
let the size estimate satisfy `EstimateMonotone`. If the candidate `c` passes the limit test in `m`,
then some change mode `m₀` of `post` is a change mode of `base` with `m₀.target = m.target`; `c`
passes the limit test in `m₀`; and the surplus of `c` in `m` is at most the surplus of `c` in `m₀`,
in the rule context of `a`. -/
theorem exists_after_passesLimitTest {sc : SearchContext} {a : Attempt} {c : Candidate}
    {base modes pre post : List ChangeMode} {m : ChangeMode} (hmodes : ListWithSplits base modes)
    (hl : modes = pre ++ m :: post) (hsplit : ¬ m.IsOneOutput)
    (hmono : sc.layout.EstimateMonotone) (hlim : sc.PassesLimitTest a c m) :
    ∃ m₀ ∈ post, m₀ ∈ base ∧ m₀.target = m.target ∧ sc.PassesLimitTest a c m₀ ∧
      (sc.attemptContext a).surplus c m ≤ (sc.attemptContext a).surplus c m₀ := by
  obtain ⟨m₀, hpost, hbase, ht⟩ := hmodes.exists_after hl hsplit
  have hone := hmodes.isOneOutput_of_mem_base hbase
  exact ⟨m₀, hpost, hbase, ht, Limits.withinLimits_of_target_eq hmono hone ht.symm hlim,
    RuleContext.surplus_le_of_target_eq (sc.ruleContext_hasModeFee a.kind) hone ht.symm c⟩

end SearchContext

end InputSelection
