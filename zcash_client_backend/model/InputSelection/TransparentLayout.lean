import InputSelection.FunctionUpdate
import InputSelection.InputClass
import InputSelection.ListSum

/-!
# The transparent part of the layout of a transaction

This module defines the transparent part of the layout of a transaction (`TransparentLayout`): the
number of inputs of each transparent input class, the serialized size of one input of each class,
and the serialized size of each transparent output. It defines the input bytes of a class, the
weighted input bytes with a weight for the legacy input bytes, the input bytes of all classes
without a weight (`TransparentLayout.totalInputBytes`), the output bytes, and the comparison of the
numbers of two transparent parts (`TransparentLayout.NumbersLe`).
-/

namespace InputSelection

/-- The transparent part of the layout of a transaction. The field `inputs` holds the number of
inputs of each transparent input class, `inputSize` the serialized size in bytes of one input of
each class, and `outputSizes` the serialized size in bytes of each transparent output. -/
@[ext]
structure TransparentLayout where
  /-- For each transparent input class, the number of inputs of the transaction in it. -/
  inputs : TransparentClass → Nat
  /-- For each transparent input class, the serialized size in bytes of one of its inputs. -/
  inputSize : TransparentClass → Nat
  /-- The serialized size in bytes of each transparent output of the transaction. -/
  outputSizes : List Nat

namespace TransparentLayout

/-- Equality of transparent parts is decidable. Two transparent parts are equal exactly when they
have the same inputs and the same input size in each transparent input class of
`TransparentClass.all`, and the same output sizes. -/
instance : DecidableEq TransparentLayout := fun a b =>
  decidable_of_iff
    ((∀ t ∈ TransparentClass.all, a.inputs t = b.inputs t ∧ a.inputSize t = b.inputSize t) ∧
      a.outputSizes = b.outputSizes)
    ⟨fun ⟨h, ho⟩ => TransparentLayout.ext
        (funext fun t => (h t (TransparentClass.mem_all t)).1)
        (funext fun t => (h t (TransparentClass.mem_all t)).2) ho,
      fun h => ⟨fun _ _ => ⟨h ▸ rfl, h ▸ rfl⟩, h ▸ rfl⟩⟩

/-- The input bytes of one transparent input class. The argument `tl` is the transparent part, and
`t` is the class. The result is `tl.inputs t * tl.inputSize t`. -/
def inputBytes (tl : TransparentLayout) (t : TransparentClass) : Nat :=
  tl.inputs t * tl.inputSize t

/-- The weighted input bytes. The argument `w` is the number of post-quantum input bytes that count
as one legacy input byte, and `tl` is the transparent part. The result is the sum over the
transparent input classes `t` of `t.byteWeight w * tl.inputBytes t`: `w` times the input bytes of
the legacy classes, plus the input bytes of the post-quantum classes. -/
def weightedInputBytes (w : Nat) (tl : TransparentLayout) : Nat :=
  (TransparentClass.all.map fun t => t.byteWeight w * tl.inputBytes t).sum

/-- The input bytes of the transparent part, without a weight. The argument `tl` is the transparent
part. The result is the sum over the transparent input classes `t` of `tl.inputBytes t`. It is
`tl.weightedInputBytes 1`: with the weight 1, every transparent input class has the byte weight 1
(`TransparentClass.byteWeight_one`). -/
def totalInputBytes (tl : TransparentLayout) : Nat :=
  tl.weightedInputBytes 1

/-- The input bytes of one transparent input class are at most the input bytes of the transparent
part without a weight: `tl.inputBytes t ≤ tl.totalInputBytes`. -/
theorem inputBytes_le_totalInputBytes (tl : TransparentLayout) (t : TransparentClass) :
    tl.inputBytes t ≤ tl.totalInputBytes := by
  have h := ListSum.sum_map_eq_add_sum_map_ite (fun u => u.byteWeight 1 * tl.inputBytes u)
    TransparentClass.all_nodup (TransparentClass.mem_all t)
  unfold totalInputBytes weightedInputBytes
  rw [h, TransparentClass.byteWeight_one, Nat.one_mul]
  exact Nat.le_add_right _ _

/-- A transparent part without inputs has no input bytes: if `tl.inputs t = 0` for every
transparent input class `t`, then `tl.totalInputBytes = 0`. -/
theorem totalInputBytes_eq_zero {tl : TransparentLayout} (h : ∀ t, tl.inputs t = 0) :
    tl.totalInputBytes = 0 := by
  unfold totalInputBytes weightedInputBytes
  exact ListSum.sum_map_eq_zero (fun t => by rw [inputBytes, h t, Nat.zero_mul, Nat.mul_zero]) _

/-- The output bytes. The argument `tl` is the transparent part. The result is the sum of
`tl.outputSizes`. -/
def outputBytes (tl : TransparentLayout) : Nat :=
  tl.outputSizes.sum

/-- The numbers of the transparent part `tl'` are at least those of the transparent part `tl`: in
each transparent input class, the number of inputs and the input bytes; the output bytes; and the
number of outputs. -/
structure NumbersLe (tl tl' : TransparentLayout) : Prop where
  /-- In each transparent input class, `tl'` has at least the inputs of `tl`. -/
  inputs_le : ∀ t, tl.inputs t ≤ tl'.inputs t
  /-- In each transparent input class, `tl'` has at least the input bytes of `tl`. -/
  inputBytes_le : ∀ t, tl.inputBytes t ≤ tl'.inputBytes t
  /-- `tl'` has at least the output bytes of `tl`. -/
  outputBytes_le : tl.outputBytes ≤ tl'.outputBytes
  /-- `tl'` has at least the outputs of `tl`. -/
  outputCount_le : tl.outputSizes.length ≤ tl'.outputSizes.length

/-- Every number of `tl` that `NumbersLe` compares is at most itself. -/
theorem NumbersLe.refl (tl : TransparentLayout) : NumbersLe tl tl :=
  ⟨fun _ => Nat.le_refl _, fun _ => Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩

/-- `NumbersLe` is transitive: if the numbers of `tl'` are at least those of `tl`, and the numbers
of `tl''` are at least those of `tl'`, then the numbers of `tl''` are at least those of `tl`. -/
theorem NumbersLe.trans {tl tl' tl'' : TransparentLayout} (h : NumbersLe tl tl')
    (h' : NumbersLe tl' tl'') : NumbersLe tl tl'' :=
  ⟨fun t => Nat.le_trans (h.inputs_le t) (h'.inputs_le t),
    fun t => Nat.le_trans (h.inputBytes_le t) (h'.inputBytes_le t),
    Nat.le_trans h.outputBytes_le h'.outputBytes_le,
    Nat.le_trans h.outputCount_le h'.outputCount_le⟩

/-- With the same input sizes and the same outputs, more inputs in each class give numbers at
least as great. Let `tl.inputs t ≤ tl'.inputs t` for every transparent input class `t`, let `tl`
and `tl'` have the same input sizes, and let them have the same output sizes. Then
`NumbersLe tl tl'` holds. -/
theorem numbersLe_of_inputs_le {tl tl' : TransparentLayout} (h : ∀ t, tl.inputs t ≤ tl'.inputs t)
    (hsize : tl.inputSize = tl'.inputSize) (hout : tl.outputSizes = tl'.outputSizes) :
    NumbersLe tl tl' :=
  ⟨h, fun t => by
      unfold inputBytes
      rw [hsize]
      exact Nat.mul_le_mul_right _ (h t),
    by
      unfold outputBytes
      rw [hout]
      exact Nat.le_refl _,
    by
      rw [hout]
      exact Nat.le_refl _⟩

/-- The weighted input bytes do not fall when the numbers grow: if `NumbersLe tl tl'`, then the
weighted input bytes of `tl` are at most those of `tl'`, for every weight `w`. -/
theorem weightedInputBytes_le_of_numbersLe {tl tl' : TransparentLayout} (h : NumbersLe tl tl')
    (w : Nat) : tl.weightedInputBytes w ≤ tl'.weightedInputBytes w :=
  ListSum.sum_map_le_sum_map (fun t => Nat.mul_le_mul_left _ (h.inputBytes_le t)) _

/-- The input bytes without a weight do not fall when the numbers grow: if `NumbersLe tl tl'`, then
`tl.totalInputBytes ≤ tl'.totalInputBytes`. -/
theorem totalInputBytes_le_of_numbersLe {tl tl' : TransparentLayout} (h : NumbersLe tl tl') :
    tl.totalInputBytes ≤ tl'.totalInputBytes :=
  weightedInputBytes_le_of_numbersLe h 1

/-- The input bytes without a weight do not depend on the outputs, and do not fall when the inputs
grow. Let `tl.inputs t ≤ tl'.inputs t` for every transparent input class `t`, and let `tl` and `tl'`
have the same input sizes. Then `tl.totalInputBytes ≤ tl'.totalInputBytes`. -/
theorem totalInputBytes_le_of_inputs_le {tl tl' : TransparentLayout}
    (h : ∀ t, tl.inputs t ≤ tl'.inputs t) (hsize : tl.inputSize = tl'.inputSize) :
    tl.totalInputBytes ≤ tl'.totalInputBytes :=
  totalInputBytes_le_of_numbersLe (tl := { tl with outputSizes := [] })
    (tl' := { tl' with outputSizes := [] }) (numbersLe_of_inputs_le h hsize rfl)

/-- The transparent part with one more input in one class. The argument `tl` is the transparent
part, and `t` is the class. The result has `tl.inputs t + 1` inputs in `t`, and the inputs of `tl`
in every other class, the input sizes of `tl` and the output sizes of `tl`. -/
def addOne (tl : TransparentLayout) (t : TransparentClass) : TransparentLayout :=
  { tl with inputs := Fun.update tl.inputs t (tl.inputs t + 1) }

/-- With one more input in the class `t`, the weighted input bytes grow by the weighted size of an
input of `t`: `(tl.addOne t).weightedInputBytes w` is
`tl.weightedInputBytes w + t.byteWeight w * tl.inputSize t`. -/
theorem weightedInputBytes_addOne (w : Nat) (tl : TransparentLayout) (t : TransparentClass) :
    (tl.addOne t).weightedInputBytes w =
      tl.weightedInputBytes w + t.byteWeight w * tl.inputSize t :=
  ListSum.sum_map_eq_add_of_eq_add TransparentClass.all_nodup (TransparentClass.mem_all t)
    (by simp only [addOne, inputBytes, Fun.update_self, Nat.add_mul, Nat.one_mul, Nat.mul_add])
    (fun u hu => by simp only [addOne, inputBytes, Fun.update_of_ne hu])

/-- With one more input in the class `t`, the input bytes without a weight grow by the size of an
input of `t`: `(tl.addOne t).totalInputBytes = tl.totalInputBytes + tl.inputSize t`. -/
theorem totalInputBytes_addOne (tl : TransparentLayout) (t : TransparentClass) :
    (tl.addOne t).totalInputBytes = tl.totalInputBytes + tl.inputSize t := by
  unfold totalInputBytes
  rw [weightedInputBytes_addOne, TransparentClass.byteWeight_one, Nat.one_mul]

/-- The weighted input bytes of a transparent part with inputs in one class alone. Let
`tl.inputs u = 0` for every transparent input class `u` other than `t`. Then the weighted input
bytes of `tl` are `t.byteWeight w * tl.inputBytes t`. -/
theorem weightedInputBytes_of_inputs_eq_zero {tl : TransparentLayout} {t : TransparentClass}
    (h : ∀ u, u ≠ t → tl.inputs u = 0) (w : Nat) :
    tl.weightedInputBytes w = t.byteWeight w * tl.inputBytes t := by
  have hsum := ListSum.sum_map_eq_add_of_eq_add (f := fun _ => 0)
    (g := fun u => u.byteWeight w * tl.inputBytes u) TransparentClass.all_nodup
    (TransparentClass.mem_all t) (v := t.byteWeight w * tl.inputBytes t) (Nat.zero_add _).symm
    (fun u hu => by simp only [inputBytes, h u hu, Nat.zero_mul, Nat.mul_zero])
  rw [ListSum.sum_map_eq_zero (fun _ => rfl), Nat.zero_add] at hsum
  exact hsum

end TransparentLayout

end InputSelection
