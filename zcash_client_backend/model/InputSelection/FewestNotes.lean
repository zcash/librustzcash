import InputSelection.LeastCount
import InputSelection.MostValuable

/-!
# The fewest first notes of a list that are worth an amount

For an amount and a list of notes, this module defines the fewest first notes of the list that are
worth at least the amount (`fewestNotesWorth?`), and their number (`fewestCountWorth?`). There are
none when the whole list is worth less than the amount. For the amount 0, they are no note. The
total value of the first notes does not fall when their number grows, so the wallet finds the number
by a binary search.

The module holds these theorems:

* the number is the least one along the list (`fewestCountWorth?_eq_some_iff`), and there is none
  exactly when the whole list is worth less than the amount (`fewestNotesWorth?_eq_none_iff`);
* let a list be ordered most valuable first, and let the wallet have its first notes, as many as a
  cap. The fewest first notes that are worth the amount are at most as many as every set of distinct
  notes of the whole list that is worth the amount (`length_fewestNotesWorth?_le`). When the first
  notes are worth less than the amount, every such set has more notes than the cap
  (`cap_lt_length_of_fewestNotesWorth?_eq_none`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The number of the fewest first notes of a list that are worth at least an amount. The argument
`a` is the amount in zatoshis, and `notes` is the list. The result is the least number `n`, from 0
to the length of the list, for which the first `n` notes are worth at least `a` together. It is
`none` when the whole list is worth less than `a`. The search is the binary search
`LeastCount.least`. -/
def fewestCountWorth? (a : Nat) (notes : List Note) : Option Nat :=
  LeastCount.least (fun n => decide (a ≤ Note.valueSum (notes.take n))) 0 notes.length

/-- The fewest first notes of a list that are worth at least an amount. The argument `a` is the
amount in zatoshis, and `notes` is the list. The result is the first notes of the list, as many as
`fewestCountWorth? a notes`, in the order of the list. It is `none` when the whole list is worth
less than `a`. -/
def fewestNotesWorth? (a : Nat) (notes : List Note) : Option (List Note) :=
  (fewestCountWorth? a notes).map notes.take

variable {a cap : Nat} {notes all chosen s : List Note}

/-- The condition of the search holds for every greater number of first notes, because one more note
does not lower the total value. -/
theorem keptUpward_worth (a : Nat) (notes : List Note) :
    LeastCount.KeptUpward (fun n => decide (a ≤ Note.valueSum (notes.take n))) 0 notes.length :=
  fun n _ _ h => decide_eq_true (Nat.le_trans (of_decide_eq_true h) (ListNat.sum_le_sum_of_sublist
    ((List.take_sublist_take_left (Nat.le_succ n)).map Note.value)))

/-- The number is `n` exactly when the list has at least `n` notes, the first `n` notes are worth at
least `a`, and fewer first notes are worth less than `a`. -/
theorem fewestCountWorth?_eq_some_iff {n : Nat} :
    fewestCountWorth? a notes = some n ↔
      n ≤ notes.length ∧ a ≤ Note.valueSum (notes.take n) ∧
        ∀ i, i < n → Note.valueSum (notes.take i) < a := by
  rw [fewestCountWorth?, LeastCount.least_eq_some_iff (keptUpward_worth a notes)]
  simp only [Nat.zero_le, true_and, decide_eq_true_eq, forall_const, decide_eq_false_iff_not,
    Nat.not_le]

/-- The fewest first notes of a list are `chosen` exactly when `fewestCountWorth?` returns the
length of `chosen`, and `chosen` is that many first notes of the list. -/
theorem fewestNotesWorth?_eq_some_iff :
    fewestNotesWorth? a notes = some chosen ↔
      fewestCountWorth? a notes = some chosen.length ∧ notes.take chosen.length = chosen := by
  rw [fewestNotesWorth?, Option.map_eq_some_iff]
  refine ⟨fun ⟨n, hn, hchosen⟩ => ?_, fun h => ⟨_, h⟩⟩
  have hlength : chosen.length = n := by
    rw [← hchosen, List.length_take_of_le (fewestCountWorth?_eq_some_iff.mp hn).1]
  rw [hlength]
  exact ⟨hn, hchosen⟩

/-- There are no such first notes exactly when the whole list is worth less than the amount. -/
theorem fewestNotesWorth?_eq_none_iff :
    fewestNotesWorth? a notes = none ↔ Note.valueSum notes < a := by
  rw [fewestNotesWorth?, Option.map_eq_none_iff, fewestCountWorth?,
    LeastCount.least_eq_none_iff (keptUpward_worth a notes)]
  constructor
  · intro h
    have hall := of_decide_eq_false (h notes.length (Nat.zero_le _) (Nat.le_refl _))
    rw [List.take_length] at hall
    exact Nat.lt_of_not_le hall
  · exact fun h n _ _ => decide_eq_false (Nat.not_le_of_lt (Nat.lt_of_le_of_lt
      (ListNat.sum_le_sum_of_sublist ((List.take_sublist n notes).map Note.value)) h))

/-- For the amount 0, the fewest first notes are no note, also for the empty list. -/
theorem fewestNotesWorth?_zero (notes : List Note) : fewestNotesWorth? 0 notes = some [] := by
  have h : fewestCountWorth? 0 notes = some 0 := fewestCountWorth?_eq_some_iff.mpr
    ⟨Nat.zero_le _, Nat.zero_le _, fun _ hi => absurd hi (Nat.not_lt_zero _)⟩
  rw [fewestNotesWorth?, h]
  rfl

/-- The fewest notes of all sets that are worth the amount.

Hypotheses: the list `all` is ordered most valuable first; `chosen` is the fewest first notes of
`all.take cap` that are worth at least `a`; and `s` is distinct notes of `all` that are worth at
least `a`. The notes of `s` can be after the first `cap` notes of `all`.

Conclusion: `chosen` has at most as many notes as `s`. -/
theorem length_fewestNotesWorth?_le (hord : MostValuableFirst all)
    (h : fewestNotesWorth? a (all.take cap) = some chosen) (hs : s.Nodup)
    (hsub : ∀ note ∈ s, note ∈ all) (ha : a ≤ Note.valueSum s) : chosen.length ≤ s.length := by
  obtain ⟨hle, _, hleast⟩ := fewestCountWorth?_eq_some_iff.mp (fewestNotesWorth?_eq_some_iff.mp h).1
  rw [List.length_take] at hle
  refine Nat.le_of_not_lt fun hlt => ?_
  have hsum := hord.valueSum_le_valueSum_take_take (cap := cap) hs hsub (by omega)
  exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hleast s.length (by omega)) (Nat.le_trans ha hsum))

/-- More notes than the cap.

Hypotheses: the list `all` is ordered most valuable first; its first `cap` notes are worth less than
`a`, so that `fewestNotesWorth? a (all.take cap)` is `none`; and `s` is distinct notes of `all` that
are worth at least `a`.

Conclusion: `s` has more than `cap` notes. For the cap 0 and a positive amount, the hypothesis on
the first notes holds, and the conclusion is that `s` has a note. -/
theorem cap_lt_length_of_fewestNotesWorth?_eq_none (hord : MostValuableFirst all)
    (h : fewestNotesWorth? a (all.take cap) = none) (hs : s.Nodup)
    (hsub : ∀ note ∈ s, note ∈ all) (ha : a ≤ Note.valueSum s) : cap < s.length := by
  refine Nat.lt_of_not_le fun hle => ?_
  have hsum := hord.valueSum_le_valueSum_take_take hs hsub hle
  have hfirst := ListNat.sum_le_sum_of_sublist
    ((List.take_sublist s.length (all.take cap)).map Note.value)
  exact Nat.lt_irrefl _ (Nat.lt_of_le_of_lt (Nat.le_trans ha (Nat.le_trans hsum hfirst))
    (fewestNotesWorth?_eq_none_iff.mp h))

end InputSelection
