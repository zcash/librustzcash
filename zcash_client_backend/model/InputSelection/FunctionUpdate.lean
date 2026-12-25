/-!
# A function with one value replaced

This module defines a function with its value at one argument replaced (`Fun.update`), for a type of
arguments with decidable equality. The model has such functions on the value pools, on the
transparent input classes and on the input classes. Core Lean has no such function.

The module holds these theorems: the value at the argument and at every other argument
(`Fun.update_self`, `Fun.update_of_ne`), the value at one argument replaced twice
(`Fun.update_update`), the function with its own value at an argument (`Fun.update_eq_self`), and an
element of lists that are empty except at one argument (`Fun.mem_update_nil`).
-/

namespace InputSelection

namespace Fun

variable {κ α : Type} [DecidableEq κ]

/-- A function with one value replaced. The argument `f` is the function, `x` is an argument of
`f`, and `v` is the new value. The result is a function with the value `v` at `x`, and the value
`f y` at every other `y`. -/
def update (f : κ → α) (x : κ) (v : α) : κ → α :=
  fun y => if y = x then v else f y

/-- `Fun.update f x v` has the value `v` at `x`. -/
@[simp]
theorem update_self (f : κ → α) (x : κ) (v : α) : update f x v x = v := by
  simp [update]

/-- `Fun.update f x v` has the value `f y` at every `y` other than `x`. -/
@[simp]
theorem update_of_ne {y x : κ} (h : y ≠ x) (f : κ → α) (v : α) : update f x v y = f y := by
  simp [update, h]

/-- The function `f` with the value at `x` replaced by `v` and then by `w` is `f` with the value at
`x` replaced by `w`. -/
theorem update_update (f : κ → α) (x : κ) (v w : α) :
    update (update f x v) x w = update f x w := by
  funext y
  by_cases hy : y = x
  · rw [hy, update_self, update_self]
  · rw [update_of_ne hy, update_of_ne hy, update_of_ne hy]

/-- `Fun.update f x (f x)` is `f`. -/
theorem update_eq_self (f : κ → α) (x : κ) : update f x (f x) = f := by
  funext y
  by_cases hy : y = x
  · rw [hy, update_self]
  · rw [update_of_ne hy]

/-- An element of the list at `y` of the lists that are empty except for the list `l` at `x`: if
`e` is in `Fun.update (fun _ => []) x l y`, then `y = x` and `e` is in `l`. -/
theorem mem_update_nil {x y : κ} {l : List α} {e : α} (h : e ∈ update (fun _ => []) x l y) :
    y = x ∧ e ∈ l := by
  by_cases hy : y = x
  · rw [hy, update_self] at h
    exact ⟨hy, h⟩
  · rw [update_of_ne hy] at h
    exact absurd h List.not_mem_nil

end Fun

end InputSelection
