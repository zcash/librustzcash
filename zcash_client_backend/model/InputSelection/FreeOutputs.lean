import InputSelection.AttemptFacts
import InputSelection.FurtherInputs

/-!
# The transparent outputs that can be free inputs

This module defines the transparent outputs among which the wallet looks for free inputs, for the
attempt of the result and the change mode of the unswept proposal. An uneconomic output is a
spendable transparent output worth more than 0 and at most the floor of its class. The search
selects no uneconomic output. The free outputs of a class are the outputs of the class that can be
free inputs: its uneconomic outputs at the address of a transparent input of the unswept proposal.
An uneconomic output at another address is no free output, because the transaction would then spend
from an address from which it does not spend without that input. The module defines:

* whether the transaction of the unswept proposal has a transparent input or a transparent output
  (`SearchContext.hasTransparentPart`);
* the transparent input classes among whose outputs the wallet looks for free inputs
  (`SearchContext.searchesFreeOutputs`): the source classes of the request, when the transaction has
  a transparent input or a transparent output, and no class otherwise;
* the free outputs of a class (`SearchContext.freeOutputsIn`), from the list of the class for the
  lock classes of the attempt of the result;
* these classes in the order in which the wallet goes through them
  (`SearchContext.freeOutputClasses`).

The procedure with free inputs has a step for the free outputs of each of these classes
(`SearchContext.stepInputs`).

The module holds these theorems:

* the transaction has a transparent input or a transparent output exactly when the layout of the
  unswept proposal has one (`SearchContext.hasTransparentPart_iff`);
* the classes in the order are the classes among whose outputs the wallet looks for free inputs
  (`SearchContext.mem_freeOutputClasses_iff`), each once (`SearchContext.freeOutputClasses_nodup`).
  The kinds that the wallet spends before notes come first, and the classes of one kind are in the
  order of `SearchContext.classBefore` (`SearchContext.freeOutputClasses_pairwise`);
* a free output of a class is a spendable output of the view in a lock class of the attempt, when
  the list of the class holds outputs of the view (`SearchContext.mem_view_of_mem_freeOutputsIn`). A
  further transparent input of a proposal with first free outputs of some classes is a free output
  of its class (`SearchContext.mem_freeOutputsIn_of_mem_furtherOutputs`). Outputs of the view worth
  more than their floors, followed by first free outputs of several classes, then have distinct
  outpoints (`SearchContext.outpoints_nodup_append_freeOutputs_of_sublist`). For lists that agree
  with the view, this holds for the outputs of an attempt of the search
  (`SearchContext.outpoints_nodup_append_freeOutputs`).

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

/-- The classes in the order in which the wallet looks for free inputs among their outputs. The
argument `sc` is the fixed context, `a` is the attempt of the result, and `m` is the change mode of
the unswept proposal. The result holds the classes `t` with `sc.searchesFreeOutputs a m t = true`.
The classes of the kinds that the wallet spends before notes (`TransparentKind.beforeNotes`) come
first, and those of the other kinds after them. Each of the two parts is in the order of
`SearchContext.classBefore` (`SearchContext.orderedClasses`). The values of the outputs have no part
in the order. -/
def freeOutputClasses (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    List TransparentClass :=
  sc.orderedClasses (sc.searchesFreeOutputs a m)

/-- A class is in `sc.freeOutputClasses a m` exactly when the wallet looks for free inputs among its
outputs. -/
theorem mem_freeOutputClasses_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (t : TransparentClass) :
    t ∈ sc.freeOutputClasses a m ↔ sc.searchesFreeOutputs a m t = true :=
  sc.mem_orderedClasses_iff _ t

/-- `sc.freeOutputClasses a m` has each class once. -/
theorem freeOutputClasses_nodup (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    (sc.freeOutputClasses a m).Nodup :=
  sc.orderedClasses_nodup _

/-- The order of the classes. Let `t` come before `u` in `sc.freeOutputClasses a m`. When the wallet
spends the outputs of the kind of `u` before notes, it does so for the kind of `t`. When it does so
for both kinds or for neither, `t` may come before `u` in the order of
`SearchContext.classBefore`. -/
theorem freeOutputClasses_pairwise (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    (sc.freeOutputClasses a m).Pairwise fun t u =>
      (u.kind.beforeNotes = true → t.kind.beforeNotes = true) ∧
        (t.kind.beforeNotes = u.kind.beforeNotes → sc.classBefore t u = true) :=
  sc.orderedClasses_pairwise _

/-! ## The free outputs of a class -/

/-- The free outputs of a transparent input class, for the attempt of the result: the outputs of the
class that can be free inputs. The argument `sc` is the fixed context, `lists` is the lists of the
search, `a` is the attempt of the result, and `t` is the class. The result is the outputs of the
list `lists.outputs a.locks t` that have the class `t`, are worth at most its floor, and are at the
address of an output of `a.outputs`, in the order of the list. When the candidates of `a` spend no
transparent output (`a.outputs = []`), the result is empty, also when the transaction has a
transparent payout or transparent change. Every output is worth more than 0
(`SpendableOutput.value_pos`). A class with the floor 0 has no free output. For lists that agree
with a view, a class with the cap 0 has an empty list. The outputs that every candidate of an
attempt of the search spends are worth more than the floors of their classes
(`SearchContext.IsOutputSet.of_mem`), so none of them is in the result. -/
def freeOutputsIn (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (t : TransparentClass) : List SpendableOutput :=
  (lists.outputs a.locks t).filter fun o => decide (o.cls = t ∧
    o.value ≤ sc.params.outputFloor t ∧ o.address ∈ a.outputs.map SpendableOutput.address)

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {m : ChangeMode}

/-- An output is a free output of the class `t` exactly when it is in the list of `t` for the lock
classes of `a`, has the class `t`, is worth at most the floor of `t`, and is at the address of an
output that every candidate of `a` spends. -/
theorem mem_freeOutputsIn_iff {t : TransparentClass} {o : SpendableOutput} :
    o ∈ sc.freeOutputsIn lists a t ↔
      o ∈ lists.outputs a.locks t ∧ o.cls = t ∧ o.value ≤ sc.params.outputFloor t ∧
        o.address ∈ a.outputs.map SpendableOutput.address := by
  rw [freeOutputsIn, List.mem_filter, decide_eq_true_iff]

/-- A free output of a class is a spendable output of the view.

Hypotheses: every output of the list of the class `t` for the lock classes of `a` is an output of
`t` in the view, for these lock classes; and `o` is a free output of `t`.

Conclusion: `o` is a spendable output of the view in a lock class of `a`. For lists that agree with
the view, the first hypothesis holds for every source class
(`SearchContext.outputs_sublist_of_agreesWith`). -/
theorem mem_view_of_mem_freeOutputsIn {t : TransparentClass}
    (hsub : lists.outputs a.locks t ⊆ v.outputsFor a.locks t) {o : SpendableOutput}
    (ho : o ∈ sc.freeOutputsIn lists a t) : o ∈ a.locks.classes.flatMap v.outputs :=
  (List.mem_filter.mp ((v.outputsFor_perm a.locks t).mem_iff.mp
    (hsub (mem_freeOutputsIn_iff.mp ho).1))).1

/-- A further transparent input of a proposal is a free output of its class.

Hypotheses: the transparent inputs of `P` are those that every candidate of `a` spends, followed by
first free outputs of each class of `classes`, in order; and `o` is a further transparent input of
`P` (`Proposal.furtherOutputs`).

Conclusion: the class of `o` is in `classes`, and `o` is a free output of its class. -/
theorem mem_freeOutputsIn_of_mem_furtherOutputs {classes : List TransparentClass}
    {P : Proposal} (h : P.ExtendsOutputs a.outputs classes (sc.freeOutputsIn lists a))
    {o : SpendableOutput} (ho : o ∈ P.furtherOutputs a) :
    o.cls ∈ classes ∧ o ∈ sc.freeOutputsIn lists a o.cls := by
  obtain ⟨j, hj⟩ := h
  rw [Proposal.furtherOutputs, hj, List.drop_left] at ho
  obtain ⟨t, ht, ho⟩ := List.mem_flatMap.mp ho
  have ho := List.mem_of_mem_take ho
  rw [(mem_freeOutputsIn_iff.mp ho).2.1]
  exact ⟨ht, ho⟩

/-- Outputs worth more than their floors and first free outputs of several classes have distinct
outpoints.

Hypotheses: `classes` has no class twice; for each class `t` of `classes`, the list of `t` for the
lock classes of `a` is a sublist of the outputs of `t` in the view, for these lock classes, most
valuable first; no two of the outputs `outputs` have the same outpoint; and each of them is an
output of the view in a lock class of `a`, worth more than the floor of its class.

Conclusion: take `outputs`, followed by the first `j t` free outputs of each class `t` of `classes`,
in order. Then no outpoint occurs twice. -/
theorem outpoints_nodup_append_freeOutputs_of_sublist {outputs : List SpendableOutput}
    {classes : List TransparentClass} (hclasses : classes.Nodup)
    (hsub : ∀ t ∈ classes, (lists.outputs a.locks t).Sublist (v.outputsFor a.locks t))
    (hnodup : (outputs.map SpendableOutput.outpoint).Nodup)
    (hview : ∀ o ∈ outputs, o ∈ a.locks.classes.flatMap v.outputs ∧
      sc.params.outputFloor o.cls < o.value) (j : TransparentClass → Nat) :
    ((outputs ++ classes.flatMap fun t =>
      (sc.freeOutputsIn lists a t).take (j t)).map SpendableOutput.outpoint).Nodup := by
  rw [List.map_append]
  refine List.nodup_append.mpr ⟨hnodup, ?_, fun x hx y hy => ?_⟩
  · exact WalletView.outpoints_nodup_flatMap hclasses fun t ht =>
      (List.take_sublist _ _).trans (List.filter_sublist.trans (hsub t ht))
  · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp hx
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hy
    obtain ⟨t, ht, hp⟩ := List.mem_flatMap.mp hp
    have hp := List.mem_of_mem_take hp
    obtain ⟨hov, hlt⟩ := hview o ho
    refine WalletView.outpoint_ne_of_ne hov
      (mem_view_of_mem_freeOutputsIn (hsub t ht).subset hp) fun heq => ?_
    obtain ⟨_, hcls, hle⟩ := mem_freeOutputsIn_iff.mp hp
    rw [heq, hcls] at hlt
    omega

/-- The outputs of an attempt and first free outputs of each class have distinct outpoints. Let the
lists agree with the view, and let `a` be an attempt of the list. Take the outputs that every
candidate of `a` spends, followed by the first `j t` free outputs of each class `t` of
`sc.freeOutputClasses a m`, in order. Then no outpoint occurs twice. -/
theorem outpoints_nodup_append_freeOutputs (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (m : ChangeMode) (j : TransparentClass → Nat) :
    ((a.outputs ++ (sc.freeOutputClasses a m).flatMap fun t =>
      (sc.freeOutputsIn lists a t).take (j t)).map SpendableOutput.outpoint).Nodup :=
  have hL := locks_mem_of_mem_attempts ha
  have hset := isOutputSet_of_mem_attempts ha
  outpoints_nodup_append_freeOutputs_of_sublist (sc.freeOutputClasses_nodup a m)
    (fun t ht => outputs_sublist_of_agreesWith hagree hL
      (Bool.and_eq_true_iff.mp ((sc.mem_freeOutputClasses_iff a m t).mp ht)).2)
    (hset.outpoints_nodup hagree hL)
    (fun _ ho => ⟨List.mem_flatMap.mpr (hset.mem_view hagree hL ho), (hset.of_mem ho).2.2⟩) j

end SearchContext

end InputSelection
