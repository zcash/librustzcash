import InputSelection.TakenChoices

/-!
# Examples for the sets of sources and the taken choices

The order of the sets of sources of three keys; the choices that the wallet takes when all inputs
pass the test, and when they do not; a set from which the wallet takes no choice; and the theorems
about these functions, instantiated. The keys are the numbers 0, 1 and 2, and the tests are bounds
on a sum of counts with weights. The module does not use an input class. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.TakenChoicesCases

open InputSelection
open InputSelection.CountChoices

/-- The test that the count of the key 0 times `a`, plus the count of the key 1 times `b`, is at
most `budget`. -/
def within (a b budget : Nat) (n : Fin 3 → Nat) : Bool :=
  decide (n 0 * a + n 1 * b ≤ budget)

/-- The greatest count of each key: 2. -/
def two : Fin 3 → Nat := fun _ => 2

/-- The counts of the keys 0 and 1 of each choice of a list. -/
def pairs (l : List (Fin 3 → Nat)) : List (Nat × Nat) := l.map fun n => (n 0, n 1)

/-! ## The sets of sources -/

/-- The sets of sources of three keys, in order. Each set comes before a set that lacks the first
key at which they differ, and the empty set is not in the list. -/
example :
    sourceSets [0, 1, 2] = [[0, 1, 2], [0, 1], [0, 2], [0], [1, 2], [1], [2]] ∧
      sourceSets ([] : List (Fin 3)) = [] := by
  decide

/-- The order of the sets, by `CountChoices.pairwise_sourceSets`: the set of the keys 0 and 2 is not
before the set of the keys 0 and 1. -/
example : ¬ [[0, 2], [0, 1]].Sublist (sourceSets ([0, 1, 2] : List (Fin 3))) := fun h => by
  have hpair := (pairwise_sourceSets (keys := ([0, 1, 2] : List (Fin 3))) (by decide)).sublist h
  obtain ⟨pre, k, post, hkeys, hpre, hk, hk'⟩ := (List.pairwise_cons.mp hpair).1 [0, 1]
    (List.mem_singleton_self _)
  have hk2 : k = 2 := by
    simp only [List.mem_cons, List.not_mem_nil, or_false, not_or] at hk hk'
    exact hk.resolve_left hk'.1
  have h1 : (1 : Fin 3) ∈ pre := by
    have hmem : (1 : Fin 3) ∈ pre ++ k :: post := hkeys ▸ by decide
    rw [hk2] at hkeys hmem
    cases pre with
    | nil => exact absurd (List.cons.inj hkeys).1 (by decide)
    | cons a rest =>
      cases rest with
      | nil => exact absurd (List.cons.inj (List.cons.inj hkeys).2).1 (by decide)
      | cons b _ =>
        rw [← (List.cons.inj (List.cons.inj hkeys).2).1]
        exact List.mem_cons_of_mem _ List.mem_cons_self
  exact absurd ((hpre 1 h1).mpr (by decide)) (by decide)

/-! ## The choices of a set -/

/-- When all inputs pass the test, the wallet takes the full choice alone from each set: here for
the sets of the keys 0 and 1, of the key 0, and of the key 1. -/
example : pairs (taken (within 1 1 4) two [0, 1]) = [(2, 2), (2, 0), (0, 2)] := by
  decide

/-- When the inputs of a set do not all pass, the wallet goes through the counts of the first key
from 2 down to 1, and takes the greatest count of the last key for each. With the weights 151 and
250 and the budget 651, these are 1 and 2. Each key alone passes with both inputs. -/
example :
    pairs (taken (within 151 250 651) two [0, 1]) = [(2, 1), (1, 2), (2, 0), (0, 2)] ∧
      lastCount (within 151 250 651) two (fun k => if k = 0 then 2 else 0) 1 = 1 := by
  decide

/-- With the budget 301, one input of each key, with the sum 401, does not pass. The wallet takes no
choice from the set of both keys. Two inputs of one key do not pass either, so the wallet takes one
input from each set of one key. -/
example : pairs (taken (within 151 250 301) two [0, 1]) = [(1, 0), (0, 1)] := by
  decide

/-- When no input passes the test, the wallet takes no choice. -/
example : pairs (taken (within 151 250 150) two [0, 1]) = [] := by
  decide

/-! ## The theorems -/

/-- The counts of the last key that pass the test are those up to the greatest, by
`CountChoices.eq_true_iff_le_lastCount`. -/
example (j : Nat) (hpos : 1 ≤ j) (hj : j ≤ two 1) :
    within 151 250 651 (Fun.update (fun _ => 1) 1 j) = true ↔
      j ≤ lastCount (within 151 250 651) two (fun _ => 1) 1 :=
  eq_true_iff_le_lastCount (test := within 151 250 651) (fun n n' hle h => by
    have h0 := Nat.mul_le_mul_right 151 (hle.le 0)
    have h1 := Nat.mul_le_mul_right 250 (hle.le 1)
    unfold within at h ⊢
    rw [decide_eq_true_iff] at h ⊢
    omega) (fun _ => 1) hpos hj

/-- The choices taken from one set come with the greater count of the first key first, by
`CountChoices.pairwise_takenFrom`. -/
example : (takenFrom (within 151 250 651) two [0, 1]).Pairwise (GreaterFirst [0, 1]) :=
  pairwise_takenFrom (by decide)

/-- The cover of every choice, by `CountChoices.exists_mem_taken`. The choice of one input of each
key passes the test, and some taken choice has the same keys and at least as many inputs of each.
That choice passes the test, by `CountChoices.of_mem_taken`. -/
example :
    ∃ n' ∈ taken (within 151 250 651) two [0, 1], (1 ≤ n' 0 ∧ 1 ≤ n' 1 ∧ n' 2 = 0) ∧
      within 151 250 651 n' = true := by
  obtain ⟨n', hn', hle⟩ := exists_mem_taken (test := within 151 250 651) (bounds := two)
    (keys := [0, 1]) (by decide) (n := fun k => if k = 2 then 0 else 1) ⟨0, by decide⟩
    (by decide) (by decide) (by decide)
  exact ⟨n', hn', ⟨hle.le 0, hle.le 1, Nat.eq_zero_of_not_pos fun h =>
    absurd ((hle.sameSources 2).mpr h) (by decide)⟩, (of_mem_taken (by decide) (by decide) hn').1⟩

end InputSelection.Examples.TakenChoicesCases
