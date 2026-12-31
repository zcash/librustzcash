import InputSelection.ChoiceWork

/-!
# Examples for the work of a selection of counts

The useful lengths and the work for three keys: with greatest counts that are too large, with
greatest counts that all pass the test, with useful lengths of 0, and without a key; a test that a
further source can turn to true; the choices taken from a set, with the counts up to the useful
lengths; and the theorems about them, instantiated. The keys are the numbers 0, 1 and 2, and the
test is a bound on a sum of counts with weights. The module does not use an input class. The root
module `InputSelection` and the model modules import no example module. `lake build` checks every
example module. -/

namespace InputSelection.Examples.ChoiceWorkCases

open InputSelection
open InputSelection.CountChoices

/-- The test that two times the count of the key 0, plus three times that of the key 1, plus five
times that of the key 2, is at most `budget`. -/
def fits (budget : Nat) (n : Fin 3 → Nat) : Bool :=
  decide (n 0 * 2 + n 1 * 3 + n 2 * 5 ≤ budget)

/-- Smaller counts with the same sources pass the test `fits budget` when greater ones do. The same
holds for all smaller counts, also with other sources. -/
theorem fits_of_le (budget : Nat) (n n' : Fin 3 → Nat) (hle : LeSameSources n n')
    (h : fits budget n' = true) : fits budget n = true := by
  have h0 := hle.le 0
  have h1 := hle.le 1
  have h2 := hle.le 2
  unfold fits at h ⊢
  rw [decide_eq_true_iff] at h ⊢
  omega

/-- The greatest count of each key: 4. -/
def four : Fin 3 → Nat := fun _ => 4

/-- The counts of the three keys of each choice of a list. -/
def triples (l : List (Fin 3 → Nat)) : List (Nat × Nat × Nat) := l.map fun n => (n 0, n 1, n 2)

/-! ## The useful lengths and the work -/

/-- With the budget 14, the set of the three keys has the useful lengths 3, 2 and 1, below the
greatest count 4. Three of the key 0 with one of each other key have the sum 14, and four have 16.
The work of the set is the product of 3 and 2. The set of the key 2 fails the test with four of the
key, and has the work 1. The set of the key 0 passes with four, and has the work 0. -/
example :
    [0, 1, 2].map (usefulLength (fits 14) four [0, 1, 2]) = [3, 2, 1] ∧
      setWork (fits 14) four [0, 1, 2] = 6 ∧ setWork (fits 14) four [2] = 1 ∧
      setWork (fits 14) four [0] = 0 := by
  decide

/-- The work with the budget 14 is 25: the 7 sets of sources, and the sum 18 of their works. -/
example :
    (sourceSets [0, 1, 2]).map (setWork (fits 14) four) = [6, 4, 4, 0, 3, 0, 1] ∧
      work (fits 14) four [0, 1, 2] = 25 := by
  decide

/-- With the budget 1, no choice with an input passes the test, and every useful length is 0. The
work of a set of two or three keys is 0. The work of a set of one key is 1, the product of no
number. -/
example :
    [0, 1, 2].map (usefulLength (fits 1) four [0, 1, 2]) = [0, 0, 0] ∧
      usefulLength (fits 1) four [0] 0 = 0 ∧
      (sourceSets [0, 1, 2]).map (setWork (fits 1) four) = [0, 0, 0, 1, 0, 1, 1] ∧
      work (fits 1) four [0, 1, 2] = 10 := by
  decide

/-! ## The choices with the counts up to the useful lengths -/

/-- The choices taken from the set of the three keys with the budget 14, by
`CountChoices.takenFrom_eq_usefulLength`. The wallet goes through 6 choices of counts of the keys 0
and 1, up to 3 and 2. It takes 4 choices. The other two choices leave no room for one of the key 2.
-/
example :
    takenFrom (fits 14) four [0, 1, 2] =
        ((choicesFrom (usefulLength (fits 14) four [0, 1, 2]) [0, 1]).filter fun counts =>
          decide (0 < lastCount (fits 14) four counts 2)).map (fun counts =>
            Fun.update counts 2 (lastCount (fits 14) four counts 2)) ∧
      (choicesFrom (usefulLength (fits 14) four [0, 1, 2]) [0, 1]).length = 6 ∧
      triples (takenFrom (fits 14) four [0, 1, 2]) =
        [(3, 1, 1), (2, 1, 1), (1, 2, 1), (1, 1, 1)] :=
  ⟨takenFrom_eq_usefulLength (fits_of_le 14) (by decide) (by decide) rfl, by decide, by decide⟩

/-- The useful lengths are no greatest counts for `CountChoices.takenFrom`. With the test that the
counts of the keys 0 and 1 are at most 2 each, both useful lengths are 2, and the wallet takes two
choices. With 2 as the greatest count of each key, the full choice passes the test, and the wallet
takes that choice alone. -/
example :
    let test := fun n : Fin 3 → Nat => decide (n 0 ≤ 2 ∧ n 1 ≤ 2)
    [0, 1].map (usefulLength test four [0, 1]) = [2, 2] ∧
      triples (takenFrom test four [0, 1]) = [(2, 2, 0), (1, 2, 0)] ∧
      triples (takenFrom test (usefulLength test four [0, 1]) [0, 1]) = [(2, 2, 0)] := by
  decide

/-! ## A test that a further source can turn to true -/

/-- The test that the counts of the keys 0 and 1 are at most 5 together, with 2 more when the count
of the key 1 is 0. The first count of the key 1 removes the addend 2. -/
def fitsWithPadding (n : Fin 3 → Nat) : Bool :=
  decide (n 0 + n 1 + (if n 1 = 0 then 2 else 0) ≤ 5)

/-- Smaller counts with the same sources pass the test `fitsWithPadding` when greater ones do.
Without the condition on the sources the statement is false: four of the key 0 with one of the key 1
pass, and four of the key 0 alone do not. -/
theorem fitsWithPadding_of_leSameSources (n n' : Fin 3 → Nat) (hle : LeSameSources n n')
    (h : fitsWithPadding n' = true) : fitsWithPadding n = true := by
  have h0 := hle.le 0
  have h1 := hle.le 1
  have hpos := hle.sameSources 1
  unfold fitsWithPadding at h ⊢
  rw [decide_eq_true_iff] at h ⊢
  split at h <;> split <;> omega

/-- The work for the test `fitsWithPadding`, with the greatest count 4 of the key 0 and the greatest
count 1 of the key 1. The full choice of both keys passes the test, and the full choice of the key 0
alone does not. So the work is 4, one more than the number 3 of the sets of sources. The condition
of `CountChoices.work_eq_length` is for the full choice of every set, and the full choice of all
keys does not give it. The wallet takes 3 choices, at most the work, by
`CountChoices.length_taken_le_work`. -/
example :
    let bounds : Fin 3 → Nat := fun k => if k = 0 then 4 else 1
    fitsWithPadding (fullChoice bounds [0, 1]) = true ∧
      fitsWithPadding (fullChoice bounds [0]) = false ∧
      work fitsWithPadding bounds [0, 1] = 4 ∧ (sourceSets ([0, 1] : List (Fin 3))).length = 3 ∧
      triples (taken fitsWithPadding bounds [0, 1]) = [(4, 1, 0), (3, 0, 0), (0, 1, 0)] ∧
      (taken fitsWithPadding bounds [0, 1]).length ≤ work fitsWithPadding bounds [0, 1] :=
  ⟨by decide, by decide, by decide, by decide, by decide,
    length_taken_le_work fitsWithPadding_of_leSameSources _ (by decide)⟩

/-! ## The theorems -/

/-- A choice with a positive count of the keys 0 and 1 alone that passes the test has at most four
of the key 0, by `CountChoices.le_usefulLength`, also for a greatest count of 100. -/
example (n : Fin 3 → Nat) (h : fits 12 n = true) (h0 : 0 < n 0) (h1 : 0 < n 1)
    (h2 : n 2 = 0) (hle : n 0 ≤ 100) : n 0 ≤ 4 := by
  have hlength : usefulLength (fits 12) (fun _ => 100) [0, 1] 0 = 4 := by decide
  rw [← hlength]
  refine le_usefulLength (fits_of_le 12) h (fun k => ?_) List.mem_cons_self hle
  match k with
  | 0 => exact iff_of_true h0 (by decide)
  | 1 => exact iff_of_true h1 (by decide)
  | 2 => exact iff_of_false (by omega) (by decide)

/-- The work of a set whose full choice fails the test, by
`CountChoices.setWork_eq_length_choicesFrom`: for the keys 0 and 1 with the budget 14, the choices
of counts of the key 0 from 1 to 4. -/
example : setWork (fits 14) four [0, 1] =
    (choicesFrom (usefulLength (fits 14) four [0, 1]) [0]).length :=
  setWork_eq_length_choicesFrom (by decide)

/-- When every full choice passes the test, the work is the number 7 of the sets of three keys, by
`CountChoices.work_eq_length` and `CountChoices.length_sourceSets`. With the greatest count 4 of
each key, the budget 40 is enough. -/
example : work (fits 40) four [0, 1, 2] = 7 := by
  have hlength := length_sourceSets ([0, 1, 2] : List (Fin 3))
  rw [work_eq_length (by decide)]
  exact Nat.succ.inj hlength

/-- Without a key the work is 0, by `CountChoices.work_eq_zero_iff`, for every test and all greatest
counts. -/
example (test : (Fin 3 → Nat) → Bool) (bounds : Fin 3 → Nat) : work test bounds [] = 0 :=
  work_eq_zero_iff.mpr rfl

/-- The wallet takes at most 25 choices with the budget 14, by `CountChoices.length_taken_le_work`.
It takes 18. -/
example :
    (taken (fits 14) four [0, 1, 2]).length ≤ work (fits 14) four [0, 1, 2] ∧
      (taken (fits 14) four [0, 1, 2]).length = 18 :=
  ⟨length_taken_le_work (fits_of_le 14) four (by decide), by decide⟩

end InputSelection.Examples.ChoiceWorkCases
