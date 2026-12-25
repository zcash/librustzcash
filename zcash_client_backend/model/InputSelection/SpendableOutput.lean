import InputSelection.InputClass

/-!
# Spendable transparent outputs

This module defines a transparent output that the wallet can spend (`SpendableOutput`), and, for a
list of such outputs, the number of outputs of a transparent input class
(`SpendableOutput.countIn`), their total value (`SpendableOutput.valueIn`), and the total value of
the list (`SpendableOutput.valueSum`).

The module holds these theorems: a list has no output of a class exactly when its outputs of the
class are worth 0 in all (`SpendableOutput.countIn_eq_zero_iff`); it has a positive number of
outputs of a class exactly when some output of the list has the class
(`SpendableOutput.countIn_pos_iff`); and the total values of all classes sum to the total value of
the list (`SpendableOutput.sum_valueIn`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- A transparent output that the wallet can spend: the transparent input class of an input that
spends it, its value in zatoshis, and its place in the order of the outpoints. An outpoint is the
transaction identifier and the index of an output. The outpoints are ordered by the bytes of the
transaction identifier, and then by the index. The type does not require that two different outputs
have different places. The view of the wallet holds that fact (`WalletView.outpoints_nodup`). Every
output of a list that the wallet reads from storage is worth more than 0, so the structure holds a
proof that its value is positive. -/
structure SpendableOutput where
  /-- The transparent input class of an input that spends the output. -/
  cls : TransparentClass
  /-- The value of the output in zatoshis. -/
  value : Nat
  /-- The place of the outpoint of the output in the order of the outpoints. -/
  outpoint : Nat
  /-- The output is worth more than 0. -/
  value_pos : 0 < value
  deriving DecidableEq, Repr

namespace SpendableOutput

/-- The number of outputs of a class. The argument `outputs` is a list of outputs, and `t` is a
transparent input class. The result is the number of outputs of the list in the class `t`. -/
def countIn (outputs : List SpendableOutput) (t : TransparentClass) : Nat :=
  (outputs.filter fun o => decide (o.cls = t)).length

/-- The total value of the outputs of a class. The argument `outputs` is a list of outputs, and `t`
is a transparent input class. The result is the sum of the values of the outputs of the list in the
class `t`. -/
def valueIn (outputs : List SpendableOutput) (t : TransparentClass) : Nat :=
  ((outputs.filter fun o => decide (o.cls = t)).map SpendableOutput.value).sum

/-- The total value of a list of outputs. The argument `outputs` is the list. The result is the sum
of the values of its outputs. -/
def valueSum (outputs : List SpendableOutput) : Nat :=
  (outputs.map SpendableOutput.value).sum

/-- The list `outputs` has no output in the class `t` exactly when its outputs in the class `t` are
worth 0 in all. -/
theorem countIn_eq_zero_iff (outputs : List SpendableOutput) (t : TransparentClass) :
    countIn outputs t = 0 ↔ valueIn outputs t = 0 := by
  rw [countIn, valueIn, List.length_eq_zero_iff,
    ListSum.sum_map_eq_zero_iff fun o _ => o.value_pos]

/-- The list `outputs` has a positive number of outputs in the class `t` exactly when some output of
the list has the class `t`. -/
theorem countIn_pos_iff (outputs : List SpendableOutput) (t : TransparentClass) :
    0 < countIn outputs t ↔ ∃ o ∈ outputs, o.cls = t := by
  rw [countIn, List.length_pos_iff_exists_mem]
  constructor
  · intro ⟨o, ho⟩
    obtain ⟨hmem, hcls⟩ := List.mem_filter.mp ho
    exact ⟨o, hmem, of_decide_eq_true hcls⟩
  · intro ⟨o, ho, ht⟩
    exact ⟨o, List.mem_filter.mpr ⟨ho, decide_eq_true ht⟩⟩

/-- The sum of `valueIn outputs t` over the list of all transparent input classes `t` is the total
value of `outputs`. -/
theorem sum_valueIn : ∀ outputs : List SpendableOutput,
    (TransparentClass.all.map (valueIn outputs)).sum = valueSum outputs
  | [] => ListSum.sum_map_eq_zero (fun _ => rfl) _
  | o :: rest => by
    have h : ∀ t, valueIn (o :: rest) t = valueIn rest t + if t = o.cls then o.value else 0 := by
      intro t
      unfold valueIn
      by_cases ht : o.cls = t
      · rw [List.filter_cons, ite_eq_left (decide_eq_true ht), List.map_cons, List.sum_cons,
          ite_eq_left ht.symm, Nat.add_comm]
      · rw [List.filter_cons, ite_eq_right (fun h => ht (of_decide_eq_true h)),
          ite_eq_right (fun h => ht h.symm), Nat.add_zero]
    rw [ListSum.sum_map_eq_add_of_eq_add (f := valueIn rest) (x := o.cls) (v := o.value)
        TransparentClass.all_nodup (TransparentClass.mem_all _) (by rw [h, ite_eq_left rfl])
        (fun t ht => by rw [h, ite_eq_right ht, Nat.add_zero]),
      sum_valueIn rest, valueSum, valueSum, List.map_cons, List.sum_cons, Nat.add_comm]

end SpendableOutput

end InputSelection
