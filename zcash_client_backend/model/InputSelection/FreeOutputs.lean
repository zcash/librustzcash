import InputSelection.AttemptFacts

/-!
# The transparent outputs that can be free inputs

This module defines the transparent outputs among which the wallet looks for free inputs, for the
attempt of the result and the change mode of the unswept proposal. An uneconomic output is
a spendable transparent output worth more than 0 and at most the floor of its class. The search
selects no uneconomic output. The module defines:

* whether the transaction of the unswept proposal has a transparent input or a transparent output
  (`SearchContext.hasTransparentPart`);
* the transparent input classes among whose outputs the wallet looks for free inputs
  (`SearchContext.searchesFreeOutputs`): the source classes of the request, when the transaction has
  a transparent input or a transparent output, and no class otherwise;
* the uneconomic outputs of a class (`SearchContext.uneconomicOutputsIn`), from the list of the
  class for the lock classes of the attempt of the result;
* these classes in the order in which the wallet goes through them
  (`SearchContext.freeOutputClasses`), and those of some kinds in that order
  (`SearchContext.freeOutputClassesOf`).

The procedure with free inputs has a step for the uneconomic outputs of each of these classes
(`SearchContext.stepInputs`).

The module holds these theorems:

* the transaction has a transparent input or a transparent output exactly when the layout of the
  unswept proposal has one (`SearchContext.hasTransparentPart_iff`);
* the classes in the order are the classes among whose outputs the wallet looks for free inputs
  (`SearchContext.mem_freeOutputClasses_iff`), each once (`SearchContext.freeOutputClasses_nodup`).
  The kinds that the wallet spends before notes come first, and the classes of one kind are in the
  order of `SearchContext.classBefore` (`SearchContext.freeOutputClasses_pairwise`);
* for lists that agree with the view, an uneconomic output of a source class is a spendable output
  of the view in a lock class of the attempt (`SearchContext.mem_view_of_mem_uneconomicOutputsIn`),
  and the outputs of the attempt followed by first uneconomic outputs of each class have distinct
  outpoints (`SearchContext.outpoints_nodup_append_uneconomicOutputs`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The classes among whose outputs the wallet looks for free inputs -/

/-- Whether the transaction of the unswept proposal has a transparent input or a transparent output.
The argument `sc` is the fixed context, `a` is the attempt of the result, and `m` is the change mode
of the unswept proposal. The result is `true` when any of three conditions holds, and `false`
otherwise: every candidate of `a` spends a transparent output, the payouts have a transparent
output, or `m` has a transparent change output. Further notes add no transparent input and no
transparent output, so the result is the same after the wallet adds free notes. -/
def hasTransparentPart (sc : SearchContext) (a : Attempt) (m : ChangeMode) : Bool :=
  !(a.outputs.isEmpty && sc.payouts.transparentOutputSizes.isEmpty &&
    m.transparentOutputSizes.isEmpty)

/-- The transaction has a transparent input or a transparent output exactly when the layout of the
unswept proposal has an input in some transparent input class or a transparent output. The layout is
that of the candidate of `notes` and the transparent outputs of `a`, in `m` and the rule context of
`a`, for every `notes`. -/
theorem hasTransparentPart_iff (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) :
    sc.hasTransparentPart a m = true ↔
      (∃ t, 0 < (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts).transparent.inputs t) ∨
      (sc.layout.layout (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts).transparent.outputSizes ≠ [] := by
  have hin : (∃ t, 0 < SpendableOutput.countIn a.outputs t) ↔ a.outputs ≠ [] := by
    constructor
    · intro ⟨t, ht⟩ hnil
      rw [hnil] at ht
      exact Nat.lt_irrefl _ ht
    · intro hne
      obtain ⟨o, ho⟩ := List.exists_mem_of_ne_nil _ hne
      exact ⟨o.cls, (SpendableOutput.countIn_pos_iff _ _).mpr ⟨o, ho, rfl⟩⟩
  rw [LayoutContext.layout_transparent_outputSizes, hasTransparentPart, ruleContext_payouts]
  refine Iff.trans ?_ (or_congr_left hin).symm
  rw [Bool.not_eq_true', Bool.and_eq_false_iff, Bool.and_eq_false_iff, List.isEmpty_eq_false_iff,
    List.isEmpty_eq_false_iff, List.isEmpty_eq_false_iff, or_assoc]
  refine or_congr_right ?_
  simp only [ne_eq, List.append_eq_nil_iff, Decidable.not_and_iff_not_or_not]

/-- Whether the wallet looks for free inputs among the outputs of a transparent input class. The
argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the change mode of the
unswept proposal, and `t` is the class. The result is `true` when the transaction of the unswept
proposal has a transparent input or a transparent output (`SearchContext.hasTransparentPart`) and
`t` is a source class of the request (`SearchContext.isSourceClass`). A class with coinbase outputs
is no source class of a request with a transparent output among its payouts. -/
def searchesFreeOutputs (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (t : TransparentClass) : Bool :=
  sc.hasTransparentPart a m && sc.isSourceClass t

/-- The classes of some kinds among whose outputs the wallet looks for free inputs, in order. The
argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the change mode of the
unswept proposal, and `keep` is `true` for the kinds. The result holds the classes `t` with
`sc.searchesFreeOutputs a m t = true` whose kind satisfies `keep`, in the order of
`SearchContext.classBefore`. Two classes that may each come before the other have the order of
`TransparentClass.all`. -/
def freeOutputClassesOf (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (keep : TransparentKind → Bool) : List TransparentClass :=
  InsertionSort.sort sc.classBefore
    (TransparentClass.all.filter fun t => sc.searchesFreeOutputs a m t && keep t.kind)

/-- The classes in the order in which the wallet looks for free inputs among their outputs. The
argument `sc` is the fixed context, `a` is the attempt of the result, and `m` is the change mode of
the unswept proposal. The result holds the classes `t` with `sc.searchesFreeOutputs a m t = true`.
The classes of the kinds that the wallet spends before notes (`TransparentKind.beforeNotes`) come
first, and those of the other kinds after them. Each of the two parts is in the order of
`SearchContext.classBefore` (`SearchContext.freeOutputClassesOf`). The values of the outputs have no
part in the order. -/
def freeOutputClasses (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    List TransparentClass :=
  sc.freeOutputClassesOf a m TransparentKind.beforeNotes ++
    sc.freeOutputClassesOf a m fun kind => !kind.beforeNotes

/-- A class is in `sc.freeOutputClassesOf a m keep` exactly when the wallet looks for free inputs
among its outputs and its kind satisfies `keep`. -/
theorem mem_freeOutputClassesOf_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (keep : TransparentKind → Bool) (t : TransparentClass) :
    t ∈ sc.freeOutputClassesOf a m keep ↔
      sc.searchesFreeOutputs a m t = true ∧ keep t.kind = true := by
  rw [freeOutputClassesOf, (InsertionSort.sort_perm _ _).mem_iff, List.mem_filter,
    Bool.and_eq_true]
  exact and_iff_right (TransparentClass.mem_all t)

/-- A class is in `sc.freeOutputClasses a m` exactly when the wallet looks for free inputs among its
outputs. -/
theorem mem_freeOutputClasses_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (t : TransparentClass) :
    t ∈ sc.freeOutputClasses a m ↔ sc.searchesFreeOutputs a m t = true := by
  rw [freeOutputClasses, List.mem_append, mem_freeOutputClassesOf_iff,
    mem_freeOutputClassesOf_iff, ← and_or_left]
  refine and_iff_left ?_
  cases t.kind.beforeNotes <;> decide

/-- `sc.freeOutputClasses a m` has each class once. -/
theorem freeOutputClasses_nodup (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    (sc.freeOutputClasses a m).Nodup := by
  refine List.nodup_append.mpr ⟨(InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), (InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), fun t ht u hu heq => ?_⟩
  have hfirst := ((mem_freeOutputClassesOf_iff ..).mp ht).2
  have hother := ((mem_freeOutputClassesOf_iff ..).mp hu).2
  rw [← heq, hfirst] at hother
  nomatch hother

/-- The order of the classes. Let `t` come before `u` in `sc.freeOutputClasses a m`. When the wallet
spends the outputs of the kind of `u` before notes, it does so for the kind of `t`. When it does so
for both kinds or for neither, `t` may come before `u` in the order of
`SearchContext.classBefore`. -/
theorem freeOutputClasses_pairwise (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    (sc.freeOutputClasses a m).Pairwise fun t u =>
      (u.kind.beforeNotes = true → t.kind.beforeNotes = true) ∧
        (t.kind.beforeNotes = u.kind.beforeNotes → sc.classBefore t u = true) := by
  have hsort := fun l => InsertionSort.pairwise_sort sc.classBefore_total sc.classBefore_trans l
  refine List.pairwise_append.mpr ⟨?_, ?_, fun t ht u hu => ?_⟩
  · exact (hsort _).imp_of_mem fun ht _ h =>
      ⟨fun _ => ((mem_freeOutputClassesOf_iff ..).mp ht).2, fun _ => h⟩
  · refine (hsort _).imp_of_mem fun _ hu h => ⟨fun hfirst => ?_, fun _ => h⟩
    have hother := ((mem_freeOutputClassesOf_iff ..).mp hu).2
    rw [hfirst] at hother
    nomatch hother
  · have hfirst := ((mem_freeOutputClassesOf_iff ..).mp ht).2
    have hother := ((mem_freeOutputClassesOf_iff ..).mp hu).2
    refine ⟨fun _ => hfirst, fun heq => ?_⟩
    rw [← heq, hfirst] at hother
    nomatch hother

/-! ## The uneconomic outputs of a class -/

/-- The uneconomic outputs of a transparent input class for the attempt of the result. The argument
`sc` is the fixed context, `lists` is the lists of the search, `a` is the attempt of the result, and
`t` is the class. The result is the outputs of the list `lists.outputs a.locks t` that have the
class `t` and are worth at most its floor, in the order of the list. Every output is worth more than
0 (`SpendableOutput.value_pos`). A class with the floor 0 has no uneconomic output. For lists that
agree with a view, a class with the cap 0 has an empty list. The outputs that every candidate of an
attempt of the search spends are worth more than the floors of their classes
(`SearchContext.IsOutputSet.of_mem`), so none of them is in the result. -/
def uneconomicOutputsIn (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (t : TransparentClass) : List SpendableOutput :=
  (lists.outputs a.locks t).filter fun o => decide (o.cls = t ∧ o.value ≤ sc.params.outputFloor t)

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {m : ChangeMode}

/-- An output is an uneconomic output of the class `t` exactly when it is in the list of `t` for the
lock classes of `a`, has the class `t` and is worth at most the floor of `t`. -/
theorem mem_uneconomicOutputsIn_iff {t : TransparentClass} {o : SpendableOutput} :
    o ∈ sc.uneconomicOutputsIn lists a t ↔
      o ∈ lists.outputs a.locks t ∧ o.cls = t ∧ o.value ≤ sc.params.outputFloor t := by
  rw [uneconomicOutputsIn, List.mem_filter, decide_eq_true_iff]

/-- For lists that agree with the view, an uneconomic output of a source class is a spendable output
of the view in a lock class of the attempt. -/
theorem mem_view_of_mem_uneconomicOutputsIn (hagree : lists.AgreesWith v sc.params)
    (hL : a.locks ∈ sc.policy.attemptLocks) {t : TransparentClass}
    (ht : sc.isSourceClass t = true) {o : SpendableOutput}
    (ho : o ∈ sc.uneconomicOutputsIn lists a t) :
    o ∈ a.locks.classes.flatMap v.outputs :=
  (List.mem_filter.mp ((v.outputsFor_perm a.locks t).mem_iff.mp
    ((outputs_sublist_of_agreesWith hagree hL ht).subset (mem_uneconomicOutputsIn_iff.mp ho).1))).1

/-- The outputs of an attempt and first uneconomic outputs of each class have distinct outpoints.
Let the lists agree with the view, and let `a` be an attempt of the list. Take the outputs that
every candidate of `a` spends, followed by the first `j t` uneconomic outputs of each class `t` of
`sc.freeOutputClasses a m`, in order. Then no outpoint occurs twice. -/
theorem outpoints_nodup_append_uneconomicOutputs (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (m : ChangeMode) (j : TransparentClass → Nat) :
    ((a.outputs ++ (sc.freeOutputClasses a m).flatMap fun t =>
      (sc.uneconomicOutputsIn lists a t).take (j t)).map SpendableOutput.outpoint).Nodup := by
  have hL := locks_mem_of_mem_attempts ha
  have hset := isOutputSet_of_mem_attempts ha
  have hsource : ∀ t ∈ sc.freeOutputClasses a m, sc.isSourceClass t = true := fun t ht =>
    (Bool.and_eq_true_iff.mp ((sc.mem_freeOutputClasses_iff a m t).mp ht)).2
  rw [List.map_append]
  refine List.nodup_append.mpr ⟨hset.outpoints_nodup hagree hL, ?_, fun x hx y hy => ?_⟩
  · rw [List.nodup_iff_pairwise_ne, List.pairwise_map]
    refine List.pairwise_flatMap.mpr ⟨fun t ht => ?_, (sc.freeOutputClasses_nodup a m).imp_of_mem
      fun ht hu htu o ho p hp => ?_⟩
    · exact (((v.outputsFor_perm a.locks t).pairwise_iff fun h heq => h heq.symm).mpr
        ((v.outpoints_pairwise a.locks).sublist List.filter_sublist)).sublist
          ((List.take_sublist _ _).trans (List.filter_sublist.trans
            (outputs_sublist_of_agreesWith hagree hL (hsource t ht))))
    · have ho := List.mem_of_mem_take ho
      have hp := List.mem_of_mem_take hp
      refine WalletView.outpoint_ne_of_ne
        (mem_view_of_mem_uneconomicOutputsIn hagree hL (hsource _ ht) ho)
        (mem_view_of_mem_uneconomicOutputsIn hagree hL (hsource _ hu) hp) fun heq => htu ?_
      rw [← (mem_uneconomicOutputsIn_iff.mp ho).2.1, ← (mem_uneconomicOutputsIn_iff.mp hp).2.1, heq]
  · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp hx
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hy
    obtain ⟨t, ht, hp⟩ := List.mem_flatMap.mp hp
    have hp := List.mem_of_mem_take hp
    obtain ⟨c, hc, hov⟩ := hset.mem_view hagree hL ho
    refine WalletView.outpoint_ne_of_ne (List.mem_flatMap.mpr ⟨c, hc, hov⟩)
      (mem_view_of_mem_uneconomicOutputsIn hagree hL (hsource t ht) hp) fun heq => ?_
    obtain ⟨_, _, hlt⟩ := hset.of_mem ho
    obtain ⟨_, hcls, hle⟩ := mem_uneconomicOutputsIn_iff.mp hp
    rw [heq, hcls] at hlt
    omega

end SearchContext

end InputSelection
