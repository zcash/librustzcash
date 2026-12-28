import InputSelection.InputClass
import InputSelection.ListNat

/-!
# Spendable transparent outputs

This module defines the address of a transparent output (`OutputAddress`), a transparent output that
the wallet can spend (`SpendableOutput`) with its transparent input class (`SpendableOutput.cls`),
the relation of two lists of such outputs with the same addresses (`SpendableOutput.SameAddresses`),
and, for a list of such outputs, the number of outputs of a transparent input class
(`SpendableOutput.countIn`), their total value (`SpendableOutput.valueIn`), and the total value of
the list (`SpendableOutput.valueSum`).

The module holds these theorems: two outputs at one address have classes that differ at most in the
coinbase status (`SpendableOutput.cls_eq_of_address_eq`); of two lists with the same addresses, one
is empty exactly when the other is (`SpendableOutput.SameAddresses.eq_nil_iff`), and one has a
post-quantum output exactly when the other has one
(`SpendableOutput.SameAddresses.any_isPostQuantum`); a list has no output of a class exactly when
its outputs of the class are worth 0 in all (`SpendableOutput.countIn_eq_zero_iff`); it has a
positive number of outputs of a class exactly when some output of the list has the class
(`SpendableOutput.countIn_pos_iff`); among lists in sequence, one for each class, the outputs of a
class are its list (`SpendableOutput.filter_flatMap_of_cls`); and the total values of all classes
sum to the total value of the list (`SpendableOutput.sum_valueIn`). The total value of lists in
sequence is the sum of their total values, a permutation has the same total value, and a part of a
list is worth at most the list (`SpendableOutput.valueSum_append` and the theorems after it).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The address of a transparent output, as the wallet knows it: the receiver that the output pays.
The structure has the kind of the outputs at the address, the size slot of an input that spends one
of them, and a number. The number tells apart the addresses of one kind and one size slot, and has
no other meaning.

The model assumes that all outputs at one address have one kind and one input size. A receiver is of
one kind. The size of an input is a function of its receiver for each sort of receiver that the
wallet can spend from. A P2PKH input has the standard size. Storage computes the size of a P2SH
input from the redeem script of the address. The wallet sets the size of a post-quantum input from
the spending key of the receiver.

The wallet must make sure of two facts when it forms a view. One receiver has one `OutputAddress`,
in every list, in every lock class and for both coinbase statuses. Two receivers have two. So a
receiver has one size slot, and the wallet has one input size for all outputs at the receiver. -/
structure OutputAddress where
  /-- The kind of the outputs at the address. -/
  kind : TransparentKind
  /-- The size slot of an input that spends an output at the address. -/
  slot : SizeSlot
  /-- The number of the address among the addresses of its kind and its size slot. -/
  number : Nat
  deriving DecidableEq, Repr

/-- A transparent output that the wallet can spend: its address, its coinbase status, its value in
zatoshis, and its place in the order of the outpoints. An outpoint is the transaction identifier and
the index of an output. The outpoints are ordered by the bytes of the transaction identifier, and
then by the index. The type does not require that two different outputs have different places. The
view of the wallet holds that fact (`WalletView.outpoints_nodup`). Every output of a list that the
wallet reads from storage is worth more than 0, so the structure holds a proof that its value is
positive. -/
structure SpendableOutput where
  /-- The address of the output. -/
  address : OutputAddress
  /-- The coinbase status of the output, as storage records it (`TransparentClass.coinbase`). -/
  coinbase : Bool
  /-- The value of the output in zatoshis. -/
  value : Nat
  /-- The place of the outpoint of the output in the order of the outpoints. -/
  outpoint : Nat
  /-- The output is worth more than 0. -/
  value_pos : 0 < value
  deriving DecidableEq, Repr

/-- The transparent input class of an input that spends an output. The argument `o` is the output.
The result has the kind and the size slot of the address of `o`, and the coinbase status of `o`. So
two outputs at one address have the same class, or two classes that differ in the coinbase status
alone. -/
def SpendableOutput.cls (o : SpendableOutput) : TransparentClass :=
  { kind := o.address.kind, slot := o.address.slot, coinbase := o.coinbase }

namespace SpendableOutput

/-- The class of an output at the address of another output. If `o` and `p` have the same address,
then the class of `o` is the class of `p` with the coinbase status of `o`. So the two classes have
the same kind and the same size slot. -/
theorem cls_eq_of_address_eq {o p : SpendableOutput} (h : o.address = p.address) :
    o.cls = { p.cls with coinbase := o.coinbase } := by
  unfold cls
  rw [h]

/-- Two lists of outputs have the same addresses. The arguments `outputs` and `outputs'` are the
lists. The proposition is that each output of either list is at the address of an output of the
other list. -/
def SameAddresses (outputs outputs' : List SpendableOutput) : Prop :=
  (∀ o ∈ outputs, o.address ∈ outputs'.map address) ∧
    ∀ o ∈ outputs', o.address ∈ outputs.map address

/-- `SameAddresses` is decidable. -/
instance (outputs outputs' : List SpendableOutput) : Decidable (SameAddresses outputs outputs') :=
  inferInstanceAs (Decidable ((∀ o ∈ outputs, o.address ∈ outputs'.map address) ∧
    ∀ o ∈ outputs', o.address ∈ outputs.map address))

/-- Of two lists with the same addresses, one is empty exactly when the other is. -/
theorem SameAddresses.eq_nil_iff {outputs outputs' : List SpendableOutput}
    (h : SameAddresses outputs outputs') : outputs = [] ↔ outputs' = [] := by
  have hnil : ∀ {l l' : List SpendableOutput}, (∀ o ∈ l, o.address ∈ l'.map address) → l' = [] →
      l = [] := fun hl heq => List.eq_nil_iff_forall_not_mem.mpr fun o ho => by
    have hmem := hl o ho
    rw [heq] at hmem
    exact absurd hmem List.not_mem_nil
  exact ⟨hnil h.2, hnil h.1⟩

/-- Of two lists with the same addresses, one has a post-quantum output exactly when the other has
one. The coinbase status has no such property: two outputs at one address can differ in it. -/
theorem SameAddresses.any_isPostQuantum {outputs outputs' : List SpendableOutput}
    (h : SameAddresses outputs outputs') :
    (outputs.any fun o => (InputClass.transparent o.cls).isPostQuantum) =
      outputs'.any fun o => (InputClass.transparent o.cls).isPostQuantum := by
  have himp : ∀ {l l' : List SpendableOutput}, (∀ o ∈ l, o.address ∈ l'.map address) →
      (∃ o ∈ l, (InputClass.transparent o.cls).isPostQuantum = true) →
      ∃ o ∈ l', (InputClass.transparent o.cls).isPostQuantum = true := fun hl ⟨o, ho, hpq⟩ => by
    obtain ⟨p, hp, heq⟩ := List.mem_map.mp (hl o ho)
    rw [cls_eq_of_address_eq heq.symm] at hpq
    exact ⟨p, hp, hpq⟩
  rw [Bool.eq_iff_iff, List.any_eq_true, List.any_eq_true]
  exact ⟨himp h.1, himp h.2⟩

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

/-- The outputs of a class among lists in sequence. Let `l` be a list of transparent input classes
without duplicates, and let every output of `f u` have the class `u`. Then the outputs of the class
`t` among the lists `f u`, for `u` in `l` in sequence, are the list `f t` when `t` is in `l`, and
none otherwise. -/
theorem filter_flatMap_of_cls {f : TransparentClass → List SpendableOutput}
    (hf : ∀ u, ∀ o ∈ f u, o.cls = u) (t : TransparentClass) :
    ∀ {l : List TransparentClass}, l.Nodup →
      (l.flatMap f).filter (fun o => decide (o.cls = t)) = if t ∈ l then f t else []
  | [], _ => rfl
  | u :: rest, hnd => by
    obtain ⟨hu, hrest⟩ := List.nodup_cons.mp hnd
    rw [List.flatMap_cons, List.filter_append, filter_flatMap_of_cls hf t hrest]
    by_cases ht : u = t
    · rw [List.filter_eq_self.mpr fun o ho => decide_eq_true ((hf u o ho).trans ht),
        ite_eq_right (ht ▸ hu), ite_eq_left (List.mem_cons.mpr (Or.inl ht.symm)), List.append_nil,
        ht]
    · rw [List.filter_eq_nil_iff.mpr fun o ho h =>
          ht ((hf u o ho).symm.trans (of_decide_eq_true h)),
        List.nil_append]
      exact ite_congr (propext ⟨List.mem_cons_of_mem u, fun h =>
        (List.mem_cons.mp h).resolve_left fun h' => ht h'.symm⟩) (fun _ => rfl) fun _ => rfl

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

/-- The total value of two lists in sequence is the sum of their total values. -/
theorem valueSum_append (l l' : List SpendableOutput) :
    valueSum (l ++ l') = valueSum l + valueSum l' := by
  rw [valueSum, valueSum, valueSum, List.map_append, List.sum_append]

/-- Two lists that are permutations of each other have the same total value. -/
theorem valueSum_eq_of_perm {l l' : List SpendableOutput} (h : l.Perm l') :
    valueSum l = valueSum l' :=
  (h.map _).sum_nat

/-- A list whose outputs are some of the outputs of another list, in the same order, is worth at
most the other list. -/
theorem valueSum_le_of_sublist {l l' : List SpendableOutput} (h : l.Sublist l') :
    valueSum l ≤ valueSum l' :=
  ListNat.sum_le_sum_of_sublist (h.map _)

/-- The total value of the lists `f i` in sequence, for the elements `i` of a list, is the sum of
their total values. -/
theorem valueSum_flatMap {ι : Type} (f : ι → List SpendableOutput) :
    ∀ l : List ι, valueSum (l.flatMap f) = (l.map fun i => valueSum (f i)).sum
  | [] => rfl
  | i :: rest => by
    rw [List.flatMap_cons, valueSum_append, valueSum_flatMap f rest, List.map_cons, List.sum_cons]

end SpendableOutput

end InputSelection
