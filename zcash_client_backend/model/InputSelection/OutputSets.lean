import InputSelection.SearchContext
import InputSelection.GrowingSets

/-!
# The sets of transparent outputs of a request

This module defines the sets of transparent outputs that the wallet forms for the lock classes of a
group, from the output lists of the search. The wallet first spends outputs of the kinds that it
spends before notes (`TransparentKind.beforeNotes`), and outputs of the other kinds only after that:

* the eligible outputs of a class are the outputs of its list worth more than its floor
  (`SearchContext.eligibleOutputsIn`). Those of the source classes come in one order over all
  classes: most valuable first, and among outputs of equal value by their classes
  (`SearchContext.outputBefore`, `SearchContext.eligibleOutputs`). Of two classes, the one with the
  smaller input comes first, and for equal sizes the one without coinbase outputs
  (`SearchContext.classBefore`);
* the first sets hold outputs of the kinds that the wallet spends before notes
  (`SearchContext.firstSets`), and the last of them is `SearchContext.lastFirstSet`, the empty set
  when there is none;
* the later sets are that last set followed by outputs of the other kinds
  (`SearchContext.laterSets`).

Every such set has outputs of the first part followed by outputs of the second part, within the byte
budget (`SearchContext.IsOutputSet`). That property is an invariant of the sets. A list can have it
without being a set that the wallet forms.

The module also defines the order in which the wallet goes through transparent input classes: the
classes of the kinds that it spends before notes, and then those of the other kinds, each part by
`SearchContext.classBefore` (`SearchContext.orderedClasses`, `SearchContext.orderedClassesOf`).

The module holds these theorems:

* the classes with a property in that order are all classes with the property, each once
  (`SearchContext.mem_orderedClasses_iff`, `SearchContext.orderedClasses_nodup`), and they have the
  order (`SearchContext.orderedClasses_pairwise`);
* the comparisons of classes and of outputs are total and transitive
  (`SearchContext.classBefore_total`, `SearchContext.classBefore_trans`,
  `SearchContext.outputBefore_total`, `SearchContext.outputBefore_trans`), so the eligible outputs
  come in the order of `SearchContext.outputBefore` (`SearchContext.eligibleOutputs_pairwise`);
* the empty set, the first sets, the last of them and the later sets are sets of transparent outputs
  of the group (`SearchContext.isOutputSet_nil` and the theorems after it);
* each output of such a set has a source class and is worth more than the floor of its class
  (`SearchContext.IsOutputSet.of_mem`); for lists that agree with the view, it is a spendable output
  of the view in a lock class of the group (`SearchContext.IsOutputSet.mem_view`), and no outpoint
  occurs twice in the set (`SearchContext.IsOutputSet.outpoints_nodup`);
* without a source class, there is no first and no later set, and the last first set is empty
  (`SearchContext.firstSets_of_no_sources`, `SearchContext.lastFirstSet_of_no_sources`,
  `SearchContext.laterSets_of_no_sources`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The order of the classes and of the outputs of all classes -/

/-- Whether a transparent input class may come before another in the order by the size of an input
and the coinbase status. The argument `sc` is the fixed context, and `t` and `u` are the classes.
The result is `true` when an input of `t` is smaller than an input of `u`, and when the two have the
same size and `t` has no coinbase outputs or `u` has coinbase outputs. Two classes of one size slot
have the same size. When two size slots have the same size, the classes without coinbase outputs of
both slots come before those with coinbase outputs. -/
def classBefore (sc : SearchContext) (t u : TransparentClass) : Bool :=
  decide (sc.layout.classSize t < sc.layout.classSize u ∨
    (sc.layout.classSize t = sc.layout.classSize u ∧ (t.coinbase = true → u.coinbase = true)))

/-- Of two transparent input classes, one may come before the other. -/
theorem classBefore_total (sc : SearchContext) (t u : TransparentClass) :
    sc.classBefore t u = true ∨ sc.classBefore u t = true := by
  unfold classBefore
  rw [decide_eq_true_iff, decide_eq_true_iff]
  have hstatus : (t.coinbase = true → u.coinbase = true) ∨
      (u.coinbase = true → t.coinbase = true) := by
    cases t.coinbase <;> cases u.coinbase <;> decide
  rcases Nat.lt_trichotomy (sc.layout.classSize t) (sc.layout.classSize u) with h | h | h
  · exact Or.inl (Or.inl h)
  · exact hstatus.imp (fun hs => Or.inr ⟨h, hs⟩) fun hs => Or.inr ⟨h.symm, hs⟩
  · exact Or.inr (Or.inl h)

/-- If `t` may come before `u`, and `u` before `w`, then `t` may come before `w`. -/
theorem classBefore_trans (sc : SearchContext) (t u w : TransparentClass)
    (h : sc.classBefore t u = true) (h' : sc.classBefore u w = true) :
    sc.classBefore t w = true := by
  unfold classBefore at h h' ⊢
  rw [decide_eq_true_iff] at h h' ⊢
  rcases h with h | ⟨h, hs⟩ <;> rcases h' with h' | ⟨h', hs'⟩
  · exact Or.inl (Nat.lt_trans h h')
  · exact Or.inl (h' ▸ h)
  · exact Or.inl (h ▸ h')
  · exact Or.inr ⟨h.trans h', fun ht => hs' (hs ht)⟩

/-- The classes of some kinds with a property, in the order by the size of an input and the coinbase
status. The argument `sc` is the fixed context, `p` is `true` for the classes with the property, and
`keep` is `true` for the kinds. The result holds the classes `t` with `p t = true` whose kind
satisfies `keep`, in the order of `SearchContext.classBefore`. Two classes that may each come before
the other have the order of `TransparentClass.all`. -/
def orderedClassesOf (sc : SearchContext) (p : TransparentClass → Bool)
    (keep : TransparentKind → Bool) : List TransparentClass :=
  InsertionSort.sort sc.classBefore (TransparentClass.all.filter fun t => p t && keep t.kind)

/-- The classes with a property, in the order in which the wallet goes through classes. The argument
`sc` is the fixed context, and `p` is `true` for the classes with the property. The classes of the
kinds that the wallet spends before notes (`TransparentKind.beforeNotes`) come first, and those of
the other kinds after them. Each of the two parts is in the order of `SearchContext.classBefore`
(`SearchContext.orderedClassesOf`). The values of the outputs have no part in the order. -/
def orderedClasses (sc : SearchContext) (p : TransparentClass → Bool) : List TransparentClass :=
  sc.orderedClassesOf p TransparentKind.beforeNotes ++
    sc.orderedClassesOf p fun kind => !kind.beforeNotes

/-- A class is in `sc.orderedClassesOf p keep` exactly when it has the property and its kind
satisfies `keep`. -/
theorem mem_orderedClassesOf_iff (sc : SearchContext) (p : TransparentClass → Bool)
    (keep : TransparentKind → Bool) (t : TransparentClass) :
    t ∈ sc.orderedClassesOf p keep ↔ p t = true ∧ keep t.kind = true := by
  rw [orderedClassesOf, (InsertionSort.sort_perm _ _).mem_iff, List.mem_filter, Bool.and_eq_true]
  exact and_iff_right (TransparentClass.mem_all t)

/-- A class is in `sc.orderedClasses p` exactly when it has the property. -/
theorem mem_orderedClasses_iff (sc : SearchContext) (p : TransparentClass → Bool)
    (t : TransparentClass) : t ∈ sc.orderedClasses p ↔ p t = true := by
  rw [orderedClasses, List.mem_append, mem_orderedClassesOf_iff, mem_orderedClassesOf_iff,
    ← and_or_left]
  refine and_iff_left ?_
  cases t.kind.beforeNotes <;> decide

/-- `sc.orderedClasses p` has each class once. -/
theorem orderedClasses_nodup (sc : SearchContext) (p : TransparentClass → Bool) :
    (sc.orderedClasses p).Nodup := by
  refine List.nodup_append.mpr ⟨(InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), (InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), fun t ht u hu heq => ?_⟩
  have hfirst := ((mem_orderedClassesOf_iff ..).mp ht).2
  have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
  rw [← heq, hfirst] at hother
  nomatch hother

/-- The order of the classes. Let `t` come before `u` in `sc.orderedClasses p`. When the wallet
spends the outputs of the kind of `u` before notes, it does so for the kind of `t`. When it does so
for both kinds or for neither, `t` may come before `u` in the order of
`SearchContext.classBefore`. -/
theorem orderedClasses_pairwise (sc : SearchContext) (p : TransparentClass → Bool) :
    (sc.orderedClasses p).Pairwise fun t u =>
      (u.kind.beforeNotes = true → t.kind.beforeNotes = true) ∧
        (t.kind.beforeNotes = u.kind.beforeNotes → sc.classBefore t u = true) := by
  have hsort := fun l => InsertionSort.pairwise_sort sc.classBefore_total sc.classBefore_trans l
  refine List.pairwise_append.mpr ⟨?_, ?_, fun t ht u hu => ?_⟩
  · exact (hsort _).imp_of_mem fun ht _ h =>
      ⟨fun _ => ((mem_orderedClassesOf_iff ..).mp ht).2, fun _ => h⟩
  · refine (hsort _).imp_of_mem fun _ hu h => ⟨fun hfirst => ?_, fun _ => h⟩
    have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
    rw [hfirst] at hother
    nomatch hother
  · have hfirst := ((mem_orderedClassesOf_iff ..).mp ht).2
    have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
    refine ⟨fun _ => hfirst, fun heq => ?_⟩
    rw [← heq, hfirst] at hother
    nomatch hother

/-- Whether an output may come before another in the order over all classes. The argument `sc` is
the fixed context, and `o` and `p` are the outputs. The result is `true` when `o` is worth more than
`p`, and when the two are worth the same and the class of `o` may come before the class of `p`
(`SearchContext.classBefore`). So for two outputs of equal value and equal input size, the result is
`false` when `o` is a coinbase output and `p` is not, and `true` otherwise. -/
def outputBefore (sc : SearchContext) (o p : SpendableOutput) : Bool :=
  decide (p.value < o.value ∨ (p.value = o.value ∧ sc.classBefore o.cls p.cls = true))

/-- Of two outputs, one may come before the other. -/
theorem outputBefore_total (sc : SearchContext) (o p : SpendableOutput) :
    sc.outputBefore o p = true ∨ sc.outputBefore p o = true := by
  unfold outputBefore
  rw [decide_eq_true_iff, decide_eq_true_iff]
  rcases Nat.lt_trichotomy o.value p.value with h | h | h
  · exact Or.inr (Or.inl h)
  · exact (sc.classBefore_total o.cls p.cls).imp (fun hc => Or.inr ⟨h.symm, hc⟩)
      fun hc => Or.inr ⟨h, hc⟩
  · exact Or.inl (Or.inl h)

/-- If `o` may come before `p`, and `p` before `q`, then `o` may come before `q`. -/
theorem outputBefore_trans (sc : SearchContext) (o p q : SpendableOutput)
    (h : sc.outputBefore o p = true) (h' : sc.outputBefore p q = true) :
    sc.outputBefore o q = true := by
  unfold outputBefore at h h' ⊢
  rw [decide_eq_true_iff] at h h' ⊢
  rcases h with h | ⟨h, hc⟩ <;> rcases h' with h' | ⟨h', hc'⟩
  · exact Or.inl (Nat.lt_trans h' h)
  · exact Or.inl (h' ▸ h)
  · exact Or.inl (h ▸ h')
  · exact Or.inr ⟨h'.trans h, sc.classBefore_trans _ _ _ hc hc'⟩

/-- The eligible outputs of a transparent input class. The argument `sc` is the fixed context,
`lists` is the lists of the search, `L` is the lock classes, and `t` is the class. The result is the
outputs of the list `lists.outputs L t` that have the class `t` and are worth more than its floor,
in the order of the list. -/
def eligibleOutputsIn (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (t : TransparentClass) : List SpendableOutput :=
  (lists.outputs L t).filter fun o => decide (o.cls = t ∧ sc.params.outputFloor t < o.value)

/-- An output is an eligible output of the class `t` exactly when it is in the list of `t` for `L`,
has the class `t` and is worth more than the floor of `t`. -/
theorem mem_eligibleOutputsIn_iff {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks}
    {t : TransparentClass} {o : SpendableOutput} :
    o ∈ sc.eligibleOutputsIn lists L t ↔
      o ∈ lists.outputs L t ∧ o.cls = t ∧ sc.params.outputFloor t < o.value := by
  rw [eligibleOutputsIn, List.mem_filter, decide_eq_true_iff]

/-- The eligible outputs of the source classes of some kinds, in the order in which the wallet goes
through them. The argument `sc` is the fixed context, `lists` is the lists of the search, `L` is the
lock classes of the group, and `keep` is `true` for the kinds. The result holds, for each source
class `t` whose kind satisfies `keep`, the eligible outputs of `t`: those of its list that have the
class `t` and are worth more than its floor (`SearchContext.eligibleOutputsIn`). An output comes
before another when it is worth more, or when it is worth the same and its input is smaller. For
equal value and equal size, an output of a class without coinbase outputs comes before an output of
a class with coinbase outputs. Two classes with the same size and the same coinbase status have the
order of `TransparentClass.all`, and within one class the order of the list decides. -/
def eligibleOutputs (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (keep : TransparentKind → Bool) : List SpendableOutput :=
  InsertionSort.sort sc.outputBefore <|
    (TransparentClass.all.filter fun t => sc.isSourceClass t && keep t.kind).flatMap
      (sc.eligibleOutputsIn lists L)

/-- The eligible outputs come in the order of the comparison: each may come before every output
after it. -/
theorem eligibleOutputs_pairwise (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (keep : TransparentKind → Bool) :
    (sc.eligibleOutputs lists L keep).Pairwise fun o p => sc.outputBefore o p = true :=
  InsertionSort.pairwise_sort sc.outputBefore_total sc.outputBefore_trans _

/-- An output is in `sc.eligibleOutputs lists L keep` exactly when its class is a source class whose
kind satisfies `keep`, it is in the list of its class for `L`, and it is worth more than the floor
of its class. -/
theorem mem_eligibleOutputs_iff (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (keep : TransparentKind → Bool) (o : SpendableOutput) :
    o ∈ sc.eligibleOutputs lists L keep ↔
      (sc.isSourceClass o.cls = true ∧ keep o.cls.kind = true) ∧
        o ∈ lists.outputs L o.cls ∧ sc.params.outputFloor o.cls < o.value := by
  rw [eligibleOutputs, (InsertionSort.sort_perm _ _).mem_iff, List.mem_flatMap]
  constructor
  · intro ⟨t, ht, ho⟩
    obtain ⟨hmem, rfl, hfloor⟩ := mem_eligibleOutputsIn_iff.mp ho
    exact ⟨Bool.and_eq_true_iff.mp (List.mem_filter.mp ht).2, hmem, hfloor⟩
  · intro ⟨hsource, hmem, hfloor⟩
    exact ⟨o.cls, List.mem_filter.mpr
      ⟨TransparentClass.mem_all _, Bool.and_eq_true_iff.mpr hsource⟩,
      mem_eligibleOutputsIn_iff.mpr ⟨hmem, rfl, hfloor⟩⟩

/-! ## The sets of a group -/

/-- The sets of outputs of the kinds that the wallet spends before notes. The argument `sc` is the
fixed context, `lists` is the lists of the search, and `L` is the lock classes of the group. The
wallet starts from the empty set, and goes through the eligible outputs of these kinds in order
(`SpendableOutput.growingSets`), with the byte budget of the limits. -/
def firstSets (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    List (List SpendableOutput) :=
  SpendableOutput.growingSets sc.layout.classSize sc.limits.transparentInputBudget []
    (sc.eligibleOutputs lists L TransparentKind.beforeNotes)

/-- The last of the first sets: every output that the wallet added. The arguments are those of
`SearchContext.firstSets`. The result is the empty set when there is no first set: no class of these
kinds is a source class, no output of them is eligible, or none is within the byte budget. -/
def lastFirstSet (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    List SpendableOutput :=
  (sc.firstSets lists L).getLast?.getD []

/-- The sets with outputs of the other kinds. The arguments are those of `SearchContext.firstSets`.
The wallet starts from `sc.lastFirstSet lists L`, and goes through the eligible outputs of the kinds
that it spends after notes, in order. The byte budget is for the whole set. -/
def laterSets (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    List (List SpendableOutput) :=
  SpendableOutput.growingSets sc.layout.classSize sc.limits.transparentInputBudget
    (sc.lastFirstSet lists L) (sc.eligibleOutputs lists L fun k => !k.beforeNotes)

/-- The property of a list `X` that every set of transparent outputs of a group has. The argument
`sc` is the fixed context, `lists` is the lists of the search, and `L` is the lock classes of the
group. The structure holds two facts: `X` has some eligible outputs of the kinds that the wallet
spends before notes, in their order, followed by some of the other kinds, in their order (`parts`);
and the input bytes of `X` are within the byte budget (`bytes`). Every set that the wallet forms has
the property. A list can have it without being such a set: when two legacy outputs both fit the byte
budget, the list with the second alone has the property, and the wallet does not form it. -/
structure IsOutputSet (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (X : List SpendableOutput) : Prop where
  /-- The set has eligible outputs of the first part, and then of the second part. -/
  parts : ∃ s₁ s₂, X = s₁ ++ s₂ ∧
    s₁.Sublist (sc.eligibleOutputs lists L TransparentKind.beforeNotes) ∧
    s₂.Sublist (sc.eligibleOutputs lists L fun k => !k.beforeNotes)
  /-- The input bytes of the set are at most the byte budget. -/
  bytes : SpendableOutput.inputBytes sc.layout.classSize X ≤ sc.limits.transparentInputBudget

variable {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks} {X : List SpendableOutput}

/-- The empty list is a set of transparent outputs of every group. -/
theorem isOutputSet_nil (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.IsOutputSet lists L [] where
  parts := ⟨[], [], rfl, List.nil_sublist _, List.nil_sublist _⟩
  bytes := Nat.zero_le _

/-- Each first set is a set of transparent outputs of the group. -/
theorem isOutputSet_of_mem_firstSets (h : X ∈ sc.firstSets lists L) :
    sc.IsOutputSet lists L X := by
  obtain ⟨s, hs, _, hX, hle⟩ := SpendableOutput.of_mem_growingSets h
  exact ⟨⟨s, [], by rw [hX, List.nil_append, List.append_nil], hs, List.nil_sublist _⟩, hle⟩

/-- The last first set is empty, or it is one of the first sets. -/
theorem lastFirstSet_eq_nil_or_mem (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.lastFirstSet lists L = [] ∨ sc.lastFirstSet lists L ∈ sc.firstSets lists L := by
  unfold lastFirstSet
  cases h : (sc.firstSets lists L).getLast? with
  | none => exact .inl rfl
  | some X => exact .inr (List.mem_of_getLast? h)

/-- The last first set holds some eligible outputs of the kinds that the wallet spends before notes,
in their order. -/
theorem lastFirstSet_sublist (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    (sc.lastFirstSet lists L).Sublist
      (sc.eligibleOutputs lists L TransparentKind.beforeNotes) := by
  rcases sc.lastFirstSet_eq_nil_or_mem lists L with h | h
  · rw [h]
    exact List.nil_sublist _
  · obtain ⟨s, hs, _, hX, _⟩ := SpendableOutput.of_mem_growingSets h
    rw [hX, List.nil_append]
    exact hs

/-- The last first set is a set of transparent outputs of the group. -/
theorem isOutputSet_lastFirstSet (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.IsOutputSet lists L (sc.lastFirstSet lists L) := by
  rcases sc.lastFirstSet_eq_nil_or_mem lists L with h | h
  · rw [h]
    exact sc.isOutputSet_nil lists L
  · exact isOutputSet_of_mem_firstSets h

/-- Each later set is a set of transparent outputs of the group. -/
theorem isOutputSet_of_mem_laterSets (h : X ∈ sc.laterSets lists L) :
    sc.IsOutputSet lists L X := by
  obtain ⟨s, hs, _, hX, hle⟩ := SpendableOutput.of_mem_growingSets h
  exact ⟨⟨_, s, hX, sc.lastFirstSet_sublist lists L, hs⟩, hle⟩

/-! ## The outputs of a set -/

/-- Each output of a set has a source class, is in the list of its class, and is worth more than the
floor of its class. -/
theorem IsOutputSet.of_mem (h : sc.IsOutputSet lists L X) {o : SpendableOutput} (ho : o ∈ X) :
    sc.isSourceClass o.cls = true ∧ o ∈ lists.outputs L o.cls ∧
      sc.params.outputFloor o.cls < o.value := by
  obtain ⟨s₁, s₂, rfl, h₁, h₂⟩ := h.parts
  cases List.mem_append.mp ho with
  | inl ho =>
    obtain ⟨⟨hs, _⟩, hmem⟩ := (sc.mem_eligibleOutputs_iff ..).mp (h₁.subset ho)
    exact ⟨hs, hmem⟩
  | inr ho =>
    obtain ⟨⟨hs, _⟩, hmem⟩ := (sc.mem_eligibleOutputs_iff ..).mp (h₂.subset ho)
    exact ⟨hs, hmem⟩

/-- Spend counts with the transparent inputs of a set of transparent outputs respect the byte
budget, in every change mode. Let `counts (.transparent t)` be the number of outputs of the set in
the class `t`, for every transparent input class `t`. -/
theorem IsOutputSet.respects_transparentInputBytes (h : sc.IsOutputSet lists L X)
    {counts : SpendCounts}
    (hcounts : ∀ t, counts (.transparent t) = SpendableOutput.countIn X t) (ctx : RuleContext)
    (m : ChangeMode) :
    sc.limits.Respects sc.layout (sc.layout.layout ctx m counts) .transparentInputBytes := by
  show (TransparentClass.all.map fun t => t.byteWeight 1 *
    (counts (.transparent t) * sc.layout.classSize t)).sum ≤ sc.limits.transparentInputBudget
  refine Nat.le_trans (Nat.le_of_eq ?_) h.bytes
  rw [← SpendableOutput.sum_countIn_mul]
  refine congrArg List.sum (List.map_congr_left fun t _ => ?_)
  rw [TransparentClass.byteWeight_one, Nat.one_mul, hcounts]

/-- For lists that agree with the view and lock classes `L` of the policy, the list of a source
class `t` holds outputs of the view: a part of the outputs of the class `t` in the lock classes `L`,
in some order. -/
theorem outputs_sublist_of_agreesWith {v : WalletView} (hagree : lists.AgreesWith v sc.params)
    (hL : L ∈ sc.policy.attemptLocks) {t : TransparentClass} (ht : sc.isSourceClass t = true) :
    (lists.outputs L t).Sublist (v.outputsFor L t) := by
  rw [hagree.outputs L hL t ht]
  exact List.take_sublist _ _

/-- For lists that agree with the view, each output of a set is a spendable output of the view in a
lock class of the group. -/
theorem IsOutputSet.mem_view {v : WalletView} (hagree : lists.AgreesWith v sc.params)
    (hL : L ∈ sc.policy.attemptLocks) (h : sc.IsOutputSet lists L X) {o : SpendableOutput}
    (ho : o ∈ X) : ∃ c ∈ L.classes, o ∈ v.outputs c := by
  obtain ⟨hs, hmem, _⟩ := h.of_mem ho
  have hview := (v.outputsFor_perm L o.cls).mem_iff.mp
    ((outputs_sublist_of_agreesWith hagree hL hs).subset hmem)
  exact List.mem_flatMap.mp (List.mem_filter.mp hview).1

/-- For lists that agree with the view, no outpoint occurs twice in a set of transparent outputs of
a group. -/
theorem IsOutputSet.outpoints_nodup {v : WalletView} (hagree : lists.AgreesWith v sc.params)
    (hL : L ∈ sc.policy.attemptLocks) (h : sc.IsOutputSet lists L X) :
    (X.map SpendableOutput.outpoint).Nodup := by
  have hview := v.outpoints_pairwise L
  have hlist : ∀ t, sc.isSourceClass t = true → ∀ o ∈ lists.outputs L t,
      o ∈ L.classes.flatMap v.outputs := fun t ht o ho =>
    (List.mem_filter.mp ((v.outputsFor_perm L t).mem_iff.mp
      ((outputs_sublist_of_agreesWith hagree hL ht).subset ho))).1
  have helig : ∀ keep, (sc.eligibleOutputs lists L keep).Pairwise fun o p =>
      o.outpoint ≠ p.outpoint := by
    intro keep
    refine ((InsertionSort.sort_perm _ _).pairwise_iff fun h heq => h heq.symm).mpr ?_
    refine List.pairwise_flatMap.mpr ⟨fun t ht => ?_,
      (TransparentClass.all_nodup.sublist List.filter_sublist).imp_of_mem
        fun ht ht' htt o ho p hp => ?_⟩
    · have hs := (Bool.and_eq_true_iff.mp (List.mem_filter.mp ht).2).1
      exact (((v.outputsFor_perm L t).pairwise_iff fun h heq => h heq.symm).mpr
        (hview.sublist List.filter_sublist)).sublist
          (List.filter_sublist.trans (outputs_sublist_of_agreesWith hagree hL hs))
    · have hs := (Bool.and_eq_true_iff.mp (List.mem_filter.mp ht).2).1
      have hs' := (Bool.and_eq_true_iff.mp (List.mem_filter.mp ht').2).1
      obtain ⟨ho, hot⟩ := List.mem_filter.mp ho
      obtain ⟨hp, hpt⟩ := List.mem_filter.mp hp
      refine WalletView.outpoint_ne_of_ne (hlist _ hs o ho) (hlist _ hs' p hp) fun heq => htt ?_
      rw [← (of_decide_eq_true hot).1, ← (of_decide_eq_true hpt).1, heq]
  rw [List.nodup_iff_pairwise_ne, List.pairwise_map]
  obtain ⟨s₁, s₂, rfl, h₁, h₂⟩ := h.parts
  refine List.pairwise_append.mpr
    ⟨(helig _).sublist h₁, (helig _).sublist h₂, fun o ho p hp => ?_⟩
  obtain ⟨⟨hs, hk⟩, ho, _⟩ := (sc.mem_eligibleOutputs_iff ..).mp (h₁.subset ho)
  obtain ⟨⟨hs', hk'⟩, hp, _⟩ := (sc.mem_eligibleOutputs_iff ..).mp (h₂.subset hp)
  refine WalletView.outpoint_ne_of_ne (hlist _ hs o ho) (hlist _ hs' p hp) fun heq => ?_
  rw [← heq, hk] at hk'
  nomatch hk'

/-! ## A request without a source class -/

/-- Without a source class, no output is eligible. -/
theorem eligibleOutputs_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists)
    (L : AttemptLocks) (keep : TransparentKind → Bool) : sc.eligibleOutputs lists L keep = [] :=
  List.eq_nil_iff_forall_not_mem.mpr fun o ho => by
    obtain ⟨⟨hs, _⟩, _⟩ := (sc.mem_eligibleOutputs_iff ..).mp ho
    rw [h] at hs
    nomatch hs

/-- Without a source class, there is no first set. -/
theorem firstSets_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists)
    (L : AttemptLocks) : sc.firstSets lists L = [] := by
  rw [firstSets, eligibleOutputs_of_no_sources h]
  rfl

/-- Without a source class, the last first set is empty. -/
theorem lastFirstSet_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists)
    (L : AttemptLocks) : sc.lastFirstSet lists L = [] := by
  rw [lastFirstSet, firstSets_of_no_sources h]
  rfl

/-- Without a source class, there is no later set. -/
theorem laterSets_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists)
    (L : AttemptLocks) : sc.laterSets lists L = [] := by
  rw [laterSets, eligibleOutputs_of_no_sources h]
  rfl

end SearchContext

end InputSelection
