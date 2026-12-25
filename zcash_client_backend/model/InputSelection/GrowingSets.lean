import InputSelection.SpendableOutput

/-!
# Sets of transparent outputs within a byte budget

This module defines the input bytes of a list of transparent outputs (`SpendableOutput.inputBytes`),
and the sets that the wallet forms from a list of outputs (`SpendableOutput.growingSets`). The
wallet goes through the list in order. It adds an output to its set when the input bytes of the set
with that output are at most the byte budget, and passes over the output otherwise. Each set after
an added output is a set of the result. An output that the wallet passes over gives no set.

The module holds these theorems:

* each set of the result is the set at the start followed by some outputs of the list in their
  order, at least one, and its input bytes are at most the budget
  (`SpendableOutput.of_mem_growingSets`);
* of each two sets of the result, the later is the earlier followed by at least one output
  (`SpendableOutput.growingSets_pairwise`);
* a set whose input bytes are at most the budget has at most as many outputs of a class of positive
  size as the budget divided by the size (`SpendableOutput.countIn_le_of_inputBytes_le`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SpendableOutput

/-- The input bytes of a list of outputs. The argument `size` gives the size of an input of each
transparent input class, and `outputs` is the list. The result is the sum of `size o.cls` over the
outputs `o` of the list. -/
def inputBytes (size : TransparentClass → Nat) (outputs : List SpendableOutput) : Nat :=
  (outputs.map fun o => size o.cls).sum

/-- The sets that the wallet forms from a list of outputs. The argument `size` gives the size of an
input of each transparent input class, `budget` is the byte budget, the next argument is the set `X`
at the start, and the last is the list of outputs in the order in which the wallet goes through it.
The wallet adds an output to the set when the input bytes of the set with that output are at most
`budget`, and passes over the output otherwise. The result holds the set after each added output, in
that order. It does not hold `X` itself. -/
def growingSets (size : TransparentClass → Nat) (budget : Nat) :
    List SpendableOutput → List SpendableOutput → List (List SpendableOutput)
  | _, [] => []
  | X, o :: rest =>
    if inputBytes size (X ++ [o]) ≤ budget then
      (X ++ [o]) :: growingSets size budget (X ++ [o]) rest
    else growingSets size budget X rest

/-- Each set that the wallet forms. If `Y` is in `growingSets size budget X l`, then `Y` is `X`
followed by a non-empty list of outputs of `l`, in the order of `l`, and the input bytes of `Y` are
at most `budget`. -/
theorem of_mem_growingSets {size : TransparentClass → Nat} {budget : Nat} :
    ∀ {l X Y : List SpendableOutput}, Y ∈ growingSets size budget X l →
      ∃ s, s.Sublist l ∧ s ≠ [] ∧ Y = X ++ s ∧ inputBytes size Y ≤ budget
  | [], _, _, h => absurd h List.not_mem_nil
  | o :: rest, X, Y, h => by
    unfold growingSets at h
    split at h
    next hb =>
      cases List.mem_cons.mp h with
      | inl heq =>
        exact ⟨[o], List.Sublist.cons_cons o (List.nil_sublist rest), List.cons_ne_nil _ _, heq,
          heq ▸ hb⟩
      | inr hmem =>
        obtain ⟨s, hs, _, hY, hle⟩ := of_mem_growingSets hmem
        exact ⟨o :: s, hs.cons_cons o, List.cons_ne_nil _ _, by
          rw [hY, List.append_assoc, List.singleton_append], hle⟩
    next =>
      obtain ⟨s, hs, hne, hY, hle⟩ := of_mem_growingSets h
      exact ⟨s, hs.cons o, hne, hY, hle⟩

/-- The sets grow strictly: of each two sets of `growingSets size budget X l`, the later is the
earlier followed by at least one output. -/
theorem growingSets_pairwise (size : TransparentClass → Nat) (budget : Nat) :
    ∀ l X : List SpendableOutput, (growingSets size budget X l).Pairwise
      fun Y Z => ∃ s, s ≠ [] ∧ Z = Y ++ s
  | [], _ => List.Pairwise.nil
  | o :: rest, X => by
    unfold growingSets
    split
    · refine List.pairwise_cons.mpr ⟨fun Z hZ => ?_, growingSets_pairwise size budget rest _⟩
      obtain ⟨s, _, hne, hY, _⟩ := of_mem_growingSets hZ
      exact ⟨s, hne, hY⟩
    · exact growingSets_pairwise size budget rest X

/-- The input bytes of a list of outputs by class: the sum over all transparent input classes of the
number of outputs of the class times the size of an input of the class. -/
theorem sum_countIn_mul (size : TransparentClass → Nat) : ∀ outputs : List SpendableOutput,
    (TransparentClass.all.map fun t => countIn outputs t * size t).sum = inputBytes size outputs
  | [] => ListSum.sum_map_eq_zero (fun _ => Nat.zero_mul _) _
  | o :: rest => by
    have h : ∀ t, countIn (o :: rest) t = countIn rest t + if t = o.cls then 1 else 0 := by
      intro t
      unfold countIn
      by_cases ht : o.cls = t
      · rw [List.filter_cons, ite_eq_left (decide_eq_true ht), List.length_cons,
          ite_eq_left ht.symm]
      · rw [List.filter_cons, ite_eq_right (fun h => ht (of_decide_eq_true h)),
          ite_eq_right (fun h => ht h.symm), Nat.add_zero]
    have hsum := ListSum.sum_map_eq_add_of_eq_add (f := fun t => countIn rest t * size t)
      (g := fun t => countIn (o :: rest) t * size t) (x := o.cls) (v := size o.cls)
      TransparentClass.all_nodup (TransparentClass.mem_all _)
      (by rw [h, ite_eq_left rfl, Nat.add_mul, Nat.one_mul])
      (fun y hy => by rw [h, ite_eq_right hy, Nat.add_zero])
    rw [hsum, sum_countIn_mul size rest, inputBytes, inputBytes, List.map_cons, List.sum_cons,
      Nat.add_comm]

/-- The number of outputs of a class within the budget. If the input bytes of `outputs` are at most
`budget`, and the size of the class `t` is positive, then `outputs` has at most `budget / size t`
outputs in the class `t`. -/
theorem countIn_le_of_inputBytes_le {size : TransparentClass → Nat} {budget : Nat}
    {outputs : List SpendableOutput} {t : TransparentClass}
    (h : inputBytes size outputs ≤ budget) (ht : 0 < size t) :
    countIn outputs t ≤ budget / size t := by
  have hle : ∀ l : List SpendableOutput, countIn l t * size t ≤ inputBytes size l := by
    intro l
    induction l with
    | nil => exact Nat.le_of_eq (Nat.zero_mul _)
    | cons o rest ih =>
      unfold countIn inputBytes at ih ⊢
      rw [List.map_cons, List.sum_cons, List.filter_cons]
      split
      next heq =>
        rw [List.length_cons, Nat.add_mul, Nat.one_mul, of_decide_eq_true heq]
        omega
      next => omega
  exact (Nat.le_div_iff_mul_le ht).mpr (Nat.le_trans (hle outputs) h)

end SpendableOutput

end InputSelection
