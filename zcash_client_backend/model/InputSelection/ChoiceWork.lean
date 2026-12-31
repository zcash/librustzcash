import InputSelection.ListSum
import InputSelection.TakenChoices

/-!
# The work of a selection of counts

The wallet goes through the sets of sources of a list of keys, and takes choices of counts from each
set (`CountChoices.taken`). When the full choice of a set fails the test, the wallet looks for a
greatest count of the last key, for many choices of counts of the other keys. This module defines a
number for such a selection: the work.

The work is about a wallet that goes through the counts of the other keys only up to their useful
lengths, after a first test of the full choice that fails. That wallet makes one search for each
choice of counts of the other keys. The work is the number of these searches, plus one for each set.
The wallet takes the same choices as without the useful lengths, for keys without a duplicate and a
test that smaller counts with the same sources pass when greater ones do.

The module defines:

* the useful length of a key in a set (`CountChoices.usefulLength`): the greatest count of the key,
  up to its greatest count, with which the choice with that count and the count 1 of each other key
  of the set passes the test, and 0 when there is none;
* the work of a set (`CountChoices.setWork`): 0 when the full choice of the set passes the test, and
  otherwise the product of the useful lengths of all keys of the set but the last. For a set with
  one key, that product is 1;
* the work of a list of keys (`CountChoices.work`): the number of the sets of sources, plus the sum
  of their works.

The module holds these theorems for a test that smaller counts with the same sources pass when
greater ones do. The last three have a further hypothesis: the set or the list of keys has no
duplicate.

* no choice with a positive count of each key of a set passes the test with a count above the useful
  length (`CountChoices.le_usefulLength`);
* for a set whose full choice fails the test, the wallet takes the same choices in the same order
  when the count of each key but the last goes only up to its useful length
  (`CountChoices.takenFrom_eq_usefulLength`);
* the wallet takes from one set at most one choice more than the work of the set
  (`CountChoices.length_takenFrom_le`);
* the wallet takes from all sets together at most as many choices as the work of the list of keys
  (`CountChoices.length_taken_le_work`). That work is the sum of the works of the sets, plus 1 for
  each set.

These theorems hold for every test:

* the work of a set whose full choice fails the test is the number of the choices of counts of all
  keys but the last, up to the useful lengths (`CountChoices.setWork_eq_length_choicesFrom`);
* when the full choice of every set passes the test, the work is the number of the sets
  (`CountChoices.work_eq_length`);
* the work is 0 exactly when the list of keys is empty (`CountChoices.work_eq_zero_iff`).

The work does not count the tests with which the wallet finds the useful lengths, or the tests of
one search for a last count. No definition or theorem of this module names a particular value pool
or a particular input class. -/

namespace InputSelection

namespace CountChoices

variable {κ : Type} [DecidableEq κ]

/-! ## The definitions -/

/-- The useful length of a key in a set of sources. The argument `test` is the test of counts,
`bounds` holds the greatest count of each key, `S` is the set, and `k` is the key. The result is the
greatest `j` from 1 to `bounds k` for which the choice with the count `j` of `k` and the count 1 of
every other key of `S` passes the test, and 0 when there is none. -/
def usefulLength (test : (κ → Nat) → Bool) (bounds : κ → Nat) (S : List κ) (k : κ) : Nat :=
  lastCount test bounds (fullChoice (fun _ => 1) S) k

/-- The work of a set of sources. The argument `test` is the test of counts, `bounds` holds the
greatest count of each key, and `S` is the set. The result is 0 when the choice with the greatest
count of every key of `S` passes the test. Otherwise it is the product of the useful lengths
(`CountChoices.usefulLength`) of all keys of `S` but the last. That product is 1 for a set with one
key, also when the useful length of that key is 0. -/
def setWork (test : (κ → Nat) → Bool) (bounds : κ → Nat) (S : List κ) : Nat :=
  if test (fullChoice bounds S) then 0
  else (S.dropLast.map (usefulLength test bounds S)).prod

/-- The work of a list of keys. The argument `test` is the test of counts, `bounds` holds the
greatest count of each key, and `keys` is the list of keys. The result is the number of the sets of
sources (`CountChoices.sourceSets`), plus the sum of the works of these sets
(`CountChoices.setWork`). -/
def work (test : (κ → Nat) → Bool) (bounds : κ → Nat) (keys : List κ) : Nat :=
  (sourceSets keys).length + ((sourceSets keys).map (setWork test bounds)).sum

variable {test : (κ → Nat) → Bool} {bounds : κ → Nat} {keys S : List κ}

/-! ## The useful lengths -/

/-- No choice that passes the test has a count above the useful length. Let smaller counts with the
same sources pass the test when greater ones do. Let the choice `n` pass the test and have a
positive count at exactly the keys of the set `S`, and let its count of the key `k` of `S` be at
most `bounds k`. Then that count is at most the useful length of `k` in `S`. -/
theorem le_usefulLength
    (hmono : ∀ n n' : κ → Nat, LeSameSources n n' → test n' = true → test n = true)
    {n : κ → Nat} (htest : test n = true) (hpos : ∀ k, 0 < n k ↔ k ∈ S) {k : κ} (hk : k ∈ S)
    (hle : n k ≤ bounds k) : n k ≤ usefulLength test bounds S k := by
  refine (eq_true_iff_le_lastCount hmono _ ((hpos k).mpr hk) hle).mp
    (hmono _ n (.of_le (fun j => ?_) fun j h => ?_) htest) <;> by_cases hj : j = k
  · rw [hj, Fun.update_self]
    exact Nat.le_refl _
  · rw [Fun.update_of_ne hj]
    by_cases hS : j ∈ S
    · rw [fullChoice_of_mem hS]
      exact (hpos j).mpr hS
    · rw [fullChoice_of_not_mem hS]
      exact Nat.zero_le _
  · rw [hj, Fun.update_self]
    exact (hpos k).mpr hk
  · rw [Fun.update_of_ne hj, fullChoice_of_mem ((hpos j).mp h)]
    exact Nat.one_pos

/-- The choices taken from a set, with the counts up to the useful lengths.

Hypotheses: smaller counts with the same sources pass the test when greater ones do; the set `S` has
no duplicate; the full choice of `S` fails the test; and `k` is the last key of `S`.

Conclusion: the choices that the wallet takes from `S` are the result of the same steps with a
smaller greatest count of each key but the last. The wallet goes through the choices of counts of
these keys, each count from its useful length down to 1. For each of these choices, it takes the
choice with the greatest count of `k` up to `bounds k`, and no choice when that count is 0. The two
lists are equal, so the choices are the same and in the same order. -/
theorem takenFrom_eq_usefulLength
    (hmono : ∀ n n' : κ → Nat, LeSameSources n n' → test n' = true → test n = true)
    (hnd : S.Nodup) (hfull : test (fullChoice bounds S) = false) {k : κ}
    (hk : S.getLast? = some k) :
    takenFrom test bounds S =
      ((choicesFrom (usefulLength test bounds S) S.dropLast).filter fun counts =>
        decide (0 < lastCount test bounds counts k)).map fun counts =>
          Fun.update counts k (lastCount test bounds counts k) := by
  obtain ⟨hdrop, hlast⟩ := ListLast.nodup_dropLast_and_not_mem hnd hk
  have hS := ListLast.dropLast_append_of_getLast? hk
  rw [takenFrom, ite_eq_right (Bool.eq_false_iff.mp hfull), hk]
  dsimp only
  rw [filter_choicesFrom_eq hdrop (bounds' := usefulLength test bounds S)
    (fun j _ => DownwardSearch.greatest_le _ _) fun n hn hpos j hj => ?_]
  have hpos := of_decide_eq_true hpos
  obtain ⟨hin, hout⟩ := (mem_choicesFrom_iff _ hdrop n).mp hn
  have hjk : j ≠ k := fun h => hlast (h ▸ hj)
  have h := le_usefulLength (S := S) (bounds := bounds) hmono
    (DownwardSearch.greatest_spec_of_pos hpos) (fun i => ?_) (List.dropLast_subset S hj) (by
      rw [Fun.update_of_ne hjk]
      exact (hin j hj).2)
  · rw [Fun.update_of_ne hjk] at h
    exact h
  · by_cases hik : i = k
    · rw [hik, Fun.update_self]
      exact iff_of_true hpos (List.mem_of_getLast? hk)
    · rw [Fun.update_of_ne hik]
      have hmem : i ∈ S ↔ i ∈ S.dropLast := by
        rw [← hS, List.mem_append, List.mem_singleton, or_iff_left hik, hS]
      rw [hmem]
      refine ⟨fun h => Decidable.byContradiction fun hnot => ?_, fun h => (hin i h).1⟩
      rw [hout i hnot] at h
      exact Nat.lt_irrefl 0 h

/-! ## The work -/

/-- The work of a set whose full choice fails the test. It is the number of the choices of counts of
all keys of the set but the last, each count from 1 to the useful length of its key. -/
theorem setWork_eq_length_choicesFrom (hfull : test (fullChoice bounds S) = false) :
    setWork test bounds S = (choicesFrom (usefulLength test bounds S) S.dropLast).length := by
  rw [setWork, ite_eq_right (Bool.eq_false_iff.mp hfull), length_choicesFrom]

/-- The work when the full choice of every set of sources passes the test: the number of the sets,
for any greatest counts. -/
theorem work_eq_length (h : ∀ S ∈ sourceSets keys, test (fullChoice bounds S) = true) :
    work test bounds keys = (sourceSets keys).length := by
  rw [work, List.map_congr_left (f := setWork test bounds) (g := fun _ => 0)
      fun S hS => ite_eq_left (h S hS),
    List.map_const', List.sum_replicate_nat, Nat.mul_zero, Nat.add_zero]

/-- The work is 0 exactly when the list of keys is empty. -/
theorem work_eq_zero_iff : work test bounds keys = 0 ↔ keys = [] := by
  constructor
  · intro h
    have hlength := length_sourceSets keys
    unfold work at h
    cases keys with
    | nil => rfl
    | cons a rest =>
      rw [List.length_cons, Nat.pow_succ] at hlength
      have := Nat.two_pow_pos rest.length
      omega
  · rintro rfl
    rfl

/-! ## The number of the taken choices -/

/-- The number of the choices taken from a set. Let smaller counts with the same sources pass the
test when greater ones do, and let the set `S` have no duplicate. Then the wallet takes at most one
choice more from `S` than the work of `S`. -/
theorem length_takenFrom_le
    (hmono : ∀ n n' : κ → Nat, LeSameSources n n' → test n' = true → test n = true)
    (bounds : κ → Nat) (hnd : S.Nodup) :
    (takenFrom test bounds S).length ≤ 1 + setWork test bounds S := by
  cases hfull : test (fullChoice bounds S) with
  | true =>
    rw [takenFrom_of_full hfull, List.length_singleton]
    exact Nat.le_add_right _ _
  | false =>
    cases hk : S.getLast? with
    | none =>
      rw [takenFrom, ite_eq_right (Bool.eq_false_iff.mp hfull), hk]
      exact Nat.zero_le _
    | some k =>
      rw [takenFrom_eq_usefulLength hmono hnd hfull hk, List.length_map,
        setWork_eq_length_choicesFrom hfull]
      exact Nat.le_trans (List.length_filter_le _ _) (Nat.le_add_left _ _)

/-- The number of the taken choices is at most the work. Let smaller counts with the same sources
pass the test when greater ones do, and let the list of keys have no duplicate. Then the wallet
takes at most `work test bounds keys` choices from all sets of sources together. -/
theorem length_taken_le_work
    (hmono : ∀ n n' : κ → Nat, LeSameSources n n' → test n' = true → test n = true)
    (bounds : κ → Nat) (hnd : keys.Nodup) :
    (taken test bounds keys).length ≤ work test bounds keys := by
  have hle := ListSum.sum_map_le_sum_map_of_mem (l := sourceSets keys)
    (f := fun S => (takenFrom test bounds S).length) (g := fun S => 1 + setWork test bounds S)
    fun S hS => length_takenFrom_le hmono bounds ((mem_sourceSets_iff.mp hS).1.nodup hnd)
  rw [ListSum.sum_map_add, List.map_const', List.sum_replicate_nat, Nat.mul_one] at hle
  rw [taken, List.length_flatMap]
  exact hle

end CountChoices

end InputSelection
