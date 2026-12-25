import InputSelection.Sums
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for spendable transparent outputs

A function on the input classes from one function on the value pools and one on the transparent
input classes, with its value at another value pool, its comparison and its sum; and, for a list
with two P2PKH outputs and one post-quantum output, the number and the total value of the outputs of
each class, and the total value of the list.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SpendableOutputCases

open InputSelection
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase pqSingle output)

/-! ## Functions on the input classes -/

/-- The function with the value 2 at the notes of every value pool, and the value 3 at the class of
P2PKH outputs and 0 at every other transparent input class. -/
def twoAndThree : InputClass → Nat :=
  InputClass.ofParts (fun _ => 2) fun t => if t = p2pkh then 3 else 0

/-- The values at the notes of a value pool, at the class of P2PKH outputs and at another
transparent input class; and the sum over all input classes: 2 for each of the three value pools,
and 3. -/
example :
    twoAndThree (.notes .orchard) = 2 ∧ twoAndThree (.transparent p2pkh) = 3 ∧
      twoAndThree (.transparent pqSingle) = 0 ∧ sumClasses twoAndThree = 9 := by
  decide

/-- With another function on the value pools that differs only at Sapling, the value at every input
class other than the Sapling notes stays the same, by `InputClass.ofParts_eq_of_ne`. -/
example (k : InputClass) (hk : k ≠ .notes .sapling) :
    InputClass.ofParts (Pool.update (fun _ => 2) .sapling 5)
        (fun t => if t = p2pkh then 3 else 0) k = twoAndThree k :=
  InputClass.ofParts_eq_of_ne (fun _ hy => Pool.update_of_ne hy (fun _ => 2) 5) _ hk

/-- With the value 2 replaced by 7 at every value pool, no value falls, by
`InputClass.ofParts_le_ofParts`. -/
example (k : InputClass) :
    twoAndThree k ≤ InputClass.ofParts (fun _ => 7) (fun t => if t = p2pkh then 3 else 0) k :=
  InputClass.ofParts_le_ofParts (fun _ => by decide) _ k

/-- The sum over all input classes, by `InputClass.sum_map_all_ofParts`: the sum over the value
pools plus the sum over the transparent input classes. -/
example (f : Pool → Nat) (g : TransparentClass → Nat) :
    sumClasses (InputClass.ofParts f g) = sumPools f + (TransparentClass.all.map g).sum :=
  InputClass.sum_map_all_ofParts f g

/-! ## The outputs of a class -/

/-- Two P2PKH outputs worth 20,000 and 19,000, and a post-quantum output worth 9,000. -/
def threeOutputs : List SpendableOutput :=
  [output p2pkh 20_000 0, output pqSingle 9_000 1, output p2pkh 19_000 2]

/-- The number and the total value of the outputs of each class, and the total value of the list. -/
example :
    SpendableOutput.countIn threeOutputs p2pkh = 2 ∧
      SpendableOutput.valueIn threeOutputs p2pkh = 39_000 ∧
      SpendableOutput.countIn threeOutputs pqSingle = 1 ∧
      SpendableOutput.valueIn threeOutputs pqSingle = 9_000 ∧
      SpendableOutput.valueSum threeOutputs = 48_000 := by
  decide

/-- The list has no P2PKH coinbase output, so its outputs of that class are worth 0 in all, by
`SpendableOutput.countIn_eq_zero_iff`. -/
example : SpendableOutput.valueIn threeOutputs p2pkhCoinbase = 0 :=
  (SpendableOutput.countIn_eq_zero_iff threeOutputs p2pkhCoinbase).mp (by decide)

/-- The total values of all classes sum to 48,000, by `SpendableOutput.sum_valueIn`. -/
example : (TransparentClass.all.map (SpendableOutput.valueIn threeOutputs)).sum = 48_000 :=
  SpendableOutput.sum_valueIn threeOutputs

end InputSelection.Examples.SpendableOutputCases
