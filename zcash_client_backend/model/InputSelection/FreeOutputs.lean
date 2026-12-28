import InputSelection.AttemptFacts
import InputSelection.FurtherInputs

/-!
# The transparent outputs that can be free inputs

This module defines the transparent outputs that can be free inputs of a proposal, for the attempt
of the proposal without its free inputs. An uneconomic output is a spendable transparent output
worth more than 0 and at most the floor of its class. The search selects no uneconomic output. The
free outputs of a class (`SearchContext.freeOutputsIn`) are the outputs of the class that can be
free inputs: its uneconomic outputs at the address of a transparent input of that proposal, from the
list of the class for the lock classes of the attempt. An uneconomic output at another address is no
free output, because the transaction would then spend from an address from which it does not spend
without that input.

The procedure with free inputs has a step for the free outputs of each source class of the request
(`SearchContext.stepInputs`), in the order of `SearchContext.orderedSourceClasses`.

The module holds these theorems:

* a free output of a class is a spendable output of the view in a lock class of the attempt, when
  the list of the class holds outputs of the view (`SearchContext.mem_view_of_mem_freeOutputsIn`). A
  further transparent input of a proposal with first free outputs of some classes is a free output
  of its class (`SearchContext.mem_freeOutputsIn_of_mem_furtherOutputs`). Outputs of the view worth
  more than their floors, followed by first free outputs of several classes, then have distinct
  outpoints (`SearchContext.outpoints_nodup_append_freeOutputs_of_sublist`). For lists that agree
  with the view, this holds for the outputs of an attempt of the search
  (`SearchContext.outpoints_nodup_append_freeOutputs`);
* a proposal with first free outputs of some classes spends from the addresses from which it spends
  without them (`SearchContext.sameAddresses_of_extendsOutputs`). Each free transparent input has
  the kind and the input size of a transparent input of the proposal without its free inputs
  (`SearchContext.exists_classSize_eq_of_mem_furtherOutputs`). When it is the first coinbase input,
  it is at the address of an input that is no coinbase output
  (`SearchContext.exists_not_coinbase_of_first_coinbase`). In a search, a free transparent input
  occurs only for an attempt of the kind `general`
  (`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The free outputs of a class -/

/-- The free outputs of a transparent input class: the outputs of the class that can be free inputs.
The argument `sc` is the fixed context, `lists` is the lists of the search, `a` is the attempt of
the proposal without its free inputs, and `t` is the class. The result is the outputs of the list
`lists.outputs a.locks t` that have the class `t`, are worth at most its floor, and are at the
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

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}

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

/-- A proposal with free outputs spends from the addresses from which it spends without them.

Hypothesis: the transparent inputs of `P` are those that every candidate of `a` spends, followed by
first free outputs of each class of `classes`, in order.

Conclusion: the transparent inputs of `P` and `a.outputs` have the same addresses. So each further
transparent input of `P` is at the address of an output that every candidate of `a` spends. The
theorem has no hypothesis on the payouts or the change mode. -/
theorem sameAddresses_of_extendsOutputs {classes : List TransparentClass} {P : Proposal}
    (h : P.ExtendsOutputs a.outputs classes (sc.freeOutputsIn lists a)) :
    SpendableOutput.SameAddresses P.attempt.outputs a.outputs := by
  have heq := Proposal.outputs_eq_append h.outputs_prefix
  constructor
  · intro o ho
    rw [heq] at ho
    rcases List.mem_append.mp ho with ho | ho
    · exact List.mem_map_of_mem ho
    · exact (mem_freeOutputsIn_iff.mp (mem_freeOutputsIn_of_mem_furtherOutputs h ho).2).2.2.2
  · intro o ho
    rw [heq]
    exact List.mem_map_of_mem (List.mem_append_left _ ho)

/-- A free transparent input has the kind and the input size of a transparent input of the proposal
without its free inputs.

Hypotheses: the transparent inputs of `P` are those that every candidate of `a` spends, followed by
first free outputs of each class of `classes`, in order; and `o` is a further transparent input of
`P`.

Conclusion: some output `p` that every candidate of `a` spends has the address of `o`, the kind of
`o`, and the input size of `o` in the layout context. -/
theorem exists_classSize_eq_of_mem_furtherOutputs {classes : List TransparentClass} {P : Proposal}
    (h : P.ExtendsOutputs a.outputs classes (sc.freeOutputsIn lists a)) {o : SpendableOutput}
    (ho : o ∈ P.furtherOutputs a) : ∃ p ∈ a.outputs, o.address = p.address ∧
      o.cls.kind = p.cls.kind ∧ sc.layout.classSize o.cls = sc.layout.classSize p.cls := by
  obtain ⟨p, hp, heq⟩ := List.mem_map.mp
    (mem_freeOutputsIn_iff.mp (mem_freeOutputsIn_of_mem_furtherOutputs h ho).2).2.2.2
  refine ⟨p, hp, heq.symm, ?_⟩
  rw [SpendableOutput.cls_eq_of_address_eq heq.symm]
  exact ⟨rfl, rfl⟩

/-- A first coinbase input is at the address of an input that is no coinbase output.

Hypotheses: the transparent inputs of `P` are those that every candidate of `a` spends, followed by
first free outputs of each class of `classes`, in order; no output that every candidate of `a`
spends is a coinbase output; and `P` spends a coinbase output.

Conclusion: some further transparent input of `P` is a coinbase output, and is at the address of an
output that every candidate of `a` spends and that is no coinbase output. -/
theorem exists_not_coinbase_of_first_coinbase {classes : List TransparentClass} {P : Proposal}
    (h : P.ExtendsOutputs a.outputs classes (sc.freeOutputsIn lists a))
    (hfixed : a.sourceSummary.coinbase = false)
    (hcoinbase : P.attempt.sourceSummary.coinbase = true) :
    ∃ o ∈ P.furtherOutputs a, o.coinbase = true ∧
      ∃ p ∈ a.outputs, o.address = p.address ∧ p.coinbase = false := by
  have hnone : ∀ p ∈ a.outputs, p.coinbase = false := fun p hp =>
    Bool.eq_false_iff.mpr fun hc => List.any_eq_false.mp hfixed p hp hc
  obtain ⟨o, ho, hc⟩ := List.any_eq_true.mp hcoinbase
  rw [Proposal.outputs_eq_append h.outputs_prefix] at ho
  rcases List.mem_append.mp ho with ho | ho
  · exact absurd ((hnone o ho).symm.trans hc) Bool.false_ne_true
  · obtain ⟨p, hp, heq, _⟩ := exists_classSize_eq_of_mem_furtherOutputs h ho
    exact ⟨o, ho, hc, p, hp, heq, hnone p hp⟩

/-- A free transparent input occurs only for an attempt of the kind `general`.

Hypotheses: the transparent inputs of `P` are those that every candidate of `a` spends, followed by
first free outputs of each class of `classes`, in order; `a` is an attempt of the search; and `P`
has a further transparent input.

Conclusion: the kind of `a` is `general`. -/
theorem kind_eq_general_of_furtherOutputs_ne_nil {classes : List TransparentClass} {P : Proposal}
    (h : P.ExtendsOutputs a.outputs classes (sc.freeOutputsIn lists a))
    (ha : a ∈ sc.attempts lists) (hne : P.furtherOutputs a ≠ []) : a.kind = .general := by
  cases hk : a.kind with
  | general => rfl
  | paymentPool =>
    obtain ⟨_, _, _, _, hnil⟩ := sources_eq_single_of_mem_attempts ha hk
    obtain ⟨o, ho⟩ := List.exists_mem_of_ne_nil _ hne
    obtain ⟨p, hp, _⟩ := exists_classSize_eq_of_mem_furtherOutputs h ho
    rw [hnil] at hp
    exact absurd hp List.not_mem_nil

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
`sc.orderedSourceClasses`, in order. Then no outpoint occurs twice. -/
theorem outpoints_nodup_append_freeOutputs (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (j : TransparentClass → Nat) :
    ((a.outputs ++ sc.orderedSourceClasses.flatMap fun t =>
      (sc.freeOutputsIn lists a t).take (j t)).map SpendableOutput.outpoint).Nodup :=
  have hL := locks_mem_of_mem_attempts ha
  have hset := isOutputSet_of_mem_attempts ha
  outpoints_nodup_append_freeOutputs_of_sublist (sc.orderedClasses_nodup _)
    (fun t ht => outputs_sublist_of_agreesWith hagree hL
      ((sc.mem_orderedClasses_iff _ t).mp ht))
    (hset.outpoints_nodup hagree hL)
    (fun _ ho => ⟨List.mem_flatMap.mpr (hset.mem_view hagree hL ho), (hset.of_mem ho).2.2⟩) j

end SearchContext

end InputSelection
