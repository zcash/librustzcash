import InputSelection.CountChoices
import InputSelection.DownwardSearch
import InputSelection.ListPrefix
import InputSelection.ListSublists
import InputSelection.SameSources

/-!
# The sets of sources and the choices that the wallet takes from them

In the selection of an all-funds request, the wallet goes through the sets of sources, and takes
choices of counts from each of them. This module defines these sets and choices for a list of keys,
a greatest count for each key and a test of counts. A key is an element of a type with decidable
equality. In an all-funds request, the keys are the input classes with a non-empty list, the
greatest count is the length of the list, and the test is that of the limits.

The module defines:

* the sets of sources in order (`CountChoices.sourceSets`): the non-empty sublists of the list of
  keys. Of two sets, the one that has the first key at which they differ comes first
  (`CountChoices.HasFirst`);
* the sources of a choice (`CountChoices.sources`): the keys with a positive count
  (`CountChoices.mem_sources_iff`);
* the choice with the greatest count of every key of a set (`CountChoices.fullChoice`);
* the greatest count of the last key for given counts of the other keys
  (`CountChoices.lastCount`);
* the choices that the wallet takes from a set (`CountChoices.takenFrom`): the full choice alone
  when it passes the test, and otherwise, for every choice of positive counts of the other keys, the
  choice with the greatest count of the last key, when that count is positive;
* the choices that the wallet takes from all sets, in order (`CountChoices.taken`).

The module holds these theorems:

* a list is a set of sources exactly when it is a non-empty sublist of the list of keys
  (`CountChoices.mem_sourceSets_iff`). The number of the sets is two to the power of the number of
  keys, less one (`CountChoices.length_sourceSets`). For distinct keys, the sets have the order
  above (`CountChoices.pairwise_sourceSets`);
* for a test that smaller counts with the same sources pass when greater ones do, the counts of the
  last key from 1 that pass are those up to `CountChoices.lastCount`
  (`CountChoices.eq_true_iff_le_lastCount`). So a wallet can find the count by a binary search. The
  model has it as the result of a search from the greatest count downward;
* for distinct keys, of two choices taken from one set, the one that comes first has the greater
  count at the first key of the set at which they differ (`CountChoices.pairwise_takenFrom`);
* for distinct keys with positive greatest counts, a taken choice passes the test, has a positive
  count of some key and of keys of the list alone, and has at most the greatest count of each key
  (`CountChoices.of_mem_taken`);
* for distinct keys, the taken choices cover the choices on these keys that pass the test
  (`CountChoices.exists_mem_taken`). Take a choice that passes the test, has a positive count of
  some key and of keys of the list alone, and has at most the greatest count of each key. Then some
  taken choice has the same keys with a positive count and at least the count of each key.

No definition or theorem of this module names a particular value pool or a particular input class.
-/

namespace InputSelection

namespace CountChoices

variable {κ : Type}

/-! ## The sets of sources -/

/-- The sets of sources, in order. The argument `keys` is the list of keys. The result holds every
non-empty sublist of `keys`: `keys` itself first, and a set before each set that lacks the first key
at which the two differ. -/
def sourceSets (keys : List κ) : List (List κ) :=
  (ListSublists.sublists keys).reverse.filter fun S => !S.isEmpty

/-- A set of sources has the first key at which it differs from another. The argument `keys` is the
list of keys, and `S` and `S'` are the sets. The proposition is that `keys` is `pre ++ k :: post`,
the two sets have the same keys of `pre`, and `k` is in `S` and not in `S'`. -/
def HasFirst (keys S S' : List κ) : Prop :=
  ∃ pre k post, keys = pre ++ k :: post ∧ (∀ j ∈ pre, j ∈ S ↔ j ∈ S') ∧ k ∈ S ∧ k ∉ S'

/-- The sources of a choice of counts: the keys with a positive count. The argument `keys` is the
list of keys, and `n` is the choice. The result has the keys in the order of `keys`. -/
def sources (keys : List κ) (n : κ → Nat) : List κ :=
  keys.filter fun k => decide (0 < n k)

/-- The sources of a choice are the keys of the list with a positive count. -/
theorem mem_sources_iff {keys : List κ} {n : κ → Nat} {k : κ} :
    k ∈ sources keys n ↔ k ∈ keys ∧ 0 < n k := by
  rw [sources, List.mem_filter, decide_eq_true_iff]

/-- A list is a set of sources exactly when it is a sublist of the list of keys and is not empty. -/
theorem mem_sourceSets_iff {keys S : List κ} : S ∈ sourceSets keys ↔ S.Sublist keys ∧ S ≠ [] := by
  rw [sourceSets, List.mem_filter, List.mem_reverse, ListSublists.mem_sublists_iff,
    Bool.not_eq_true', List.isEmpty_eq_false_iff]

/-- The number of the sets of sources is two to the power of the number of keys, less one. The
statement has the one on the other side. -/
theorem length_sourceSets : ∀ keys : List κ, (sourceSets keys).length + 1 = 2 ^ keys.length
  | [] => rfl
  | a :: rest => by
    have ih := length_sourceSets rest
    have hall : (ListSublists.sublists rest).reverse.filter ((fun S => !S.isEmpty) ∘ List.cons a) =
        (ListSublists.sublists rest).reverse := List.filter_eq_self.mpr fun _ _ => rfl
    rw [sourceSets] at ih ⊢
    rw [ListSublists.sublists, List.reverse_append, List.filter_append, List.length_append,
      ← List.map_reverse, List.filter_map, List.length_map, hall, List.length_reverse,
      ListSublists.length_sublists, Nat.add_assoc, ih, List.length_cons, Nat.pow_succ, Nat.mul_two]

/-- For a list of keys without duplicates, each set of sources has the first key at which it differs
from a set after it. -/
theorem pairwise_sourceSets {keys : List κ} (hnd : keys.Nodup) :
    (sourceSets keys).Pairwise (HasFirst keys) := by
  suffices h : (ListSublists.sublists keys).reverse.Pairwise (HasFirst keys) from h.filter _
  induction keys with
  | nil => exact List.pairwise_singleton _ _
  | cons a rest ih =>
    obtain ⟨ha, hrest⟩ := List.nodup_cons.mp hnd
    have hnot : ∀ S ∈ (ListSublists.sublists rest).reverse, a ∉ S := fun S hS hmem =>
      ha ((ListSublists.mem_sublists_iff.mp (List.mem_reverse.mp hS)).subset hmem)
    rw [ListSublists.sublists, List.reverse_append, ← List.map_reverse]
    refine List.pairwise_append.mpr ⟨List.pairwise_map.mpr ((ih hrest).imp ?_),
      (ih hrest).imp_of_mem ?_, fun S hS S' hS' => ?_⟩
    · intro S S' ⟨pre, k, post, hkeys, hpre, hk, hk'⟩
      have hka : k ≠ a := fun h => ha (by
        rw [← h, hkeys]
        exact List.mem_append_right _ List.mem_cons_self)
      refine ⟨a :: pre, k, post, by rw [hkeys]; rfl, fun j hj => ?_, List.mem_cons_of_mem a hk,
        fun h => (List.mem_cons.mp h).elim hka hk'⟩
      rw [List.mem_cons, List.mem_cons]
      cases List.mem_cons.mp hj with
      | inl hja => exact ⟨fun _ => Or.inl hja, fun _ => Or.inl hja⟩
      | inr hjpre => exact or_congr_right (hpre j hjpre)
    · intro S S' hS hS' ⟨pre, k, post, hkeys, hpre, hk, hk'⟩
      refine ⟨a :: pre, k, post, by rw [hkeys]; rfl, fun j hj => ?_, hk, hk'⟩
      cases List.mem_cons.mp hj with
      | inl hja =>
        rw [hja]
        exact ⟨fun h => absurd h (hnot S hS), fun h => absurd h (hnot S' hS')⟩
      | inr hjpre => exact hpre j hjpre
    · obtain ⟨S₀, _, rfl⟩ := List.mem_map.mp hS
      exact ⟨[], a, rest, rfl, fun _ h => absurd h List.not_mem_nil, List.mem_cons_self,
        hnot S' hS'⟩

/-! ## The choices of a set -/

variable [DecidableEq κ]

/-- The choice with the greatest count of every key of a set. The argument `bounds` holds the
greatest count of each key, and `S` is the set. The result is `bounds k` at each key `k` of `S`, and
0 at every other key. -/
def fullChoice (bounds : κ → Nat) (S : List κ) : κ → Nat :=
  fun k => if k ∈ S then bounds k else 0

/-- The greatest count of a key with which counts pass a test. The argument `test` is the test of
counts, `bounds` holds the greatest count of each key, `counts` is the counts of the other keys, and
`k` is the key. The result is the greatest `j` from 1 to `bounds k` for which `counts` with the
count `j` of `k` passes the test, and 0 when there is none. -/
def lastCount (test : (κ → Nat) → Bool) (bounds counts : κ → Nat) (k : κ) : Nat :=
  DownwardSearch.greatest (fun j => test (Fun.update counts k j)) (bounds k)

/-- The choices that the wallet takes from a set of sources, in order. The argument `test` is the
test of counts, `bounds` holds the greatest count of each key, and `S` is the set. When the choice
with the greatest count of every key of `S` passes the test, the result holds that choice alone.
Otherwise, the wallet goes through the choices of counts of all keys of `S` but the last
(`CountChoices.choicesFrom`). For each of them, it takes the choice with the greatest count of the
last key (`CountChoices.lastCount`), and no choice when that count is 0. -/
def takenFrom (test : (κ → Nat) → Bool) (bounds : κ → Nat) (S : List κ) : List (κ → Nat) :=
  if test (fullChoice bounds S) then [fullChoice bounds S]
  else
    match S.getLast? with
    | none => []
    | some k =>
      ((choicesFrom bounds S.dropLast).filter fun counts =>
        decide (0 < lastCount test bounds counts k)).map fun counts =>
          Fun.update counts k (lastCount test bounds counts k)

/-- The choices that the wallet takes from all sets of sources, in order: those of each set of
`CountChoices.sourceSets keys`, set by set. The argument `test` is the test of counts, `bounds`
holds the greatest count of each key, and `keys` is the list of keys. -/
def taken (test : (κ → Nat) → Bool) (bounds : κ → Nat) (keys : List κ) : List (κ → Nat) :=
  (sourceSets keys).flatMap (takenFrom test bounds)

variable {test : (κ → Nat) → Bool} {bounds : κ → Nat} {keys S : List κ}

/-- The full choice of a set is `bounds k` at a key `k` of the set. -/
theorem fullChoice_of_mem {k : κ} (h : k ∈ S) : fullChoice bounds S k = bounds k :=
  ite_eq_left h

/-- The full choice of a set is 0 at a key that is not in the set. -/
theorem fullChoice_of_not_mem {k : κ} (h : k ∉ S) : fullChoice bounds S k = 0 :=
  ite_eq_right h

/-- The counts of the last key that pass the test. Let smaller counts with the same sources pass the
test when greater ones do. Then `counts` with the count `j` of the key `k`, from 1 to `bounds k`,
passes the test exactly when `j` is at most `lastCount test bounds counts k`. -/
theorem eq_true_iff_le_lastCount
    (hmono : ∀ n n' : κ → Nat, LeSameSources n n' → test n' = true → test n = true)
    (counts : κ → Nat) {k : κ} {j : Nat} (hpos : 1 ≤ j) (hj : j ≤ bounds k) :
    test (Fun.update counts k j) = true ↔ j ≤ lastCount test bounds counts k := by
  exact DownwardSearch.eq_true_iff_le_greatest (P := fun j => test (Fun.update counts k j))
    (fun _ _ hi hii' h => hmono _ _ (.update hi hii' counts k) h) (fun h => absurd h (by omega)) hj

/-- The choices taken from a set, when the full choice passes the test: the full choice alone. -/
theorem takenFrom_of_full (h : test (fullChoice bounds S) = true) :
    takenFrom test bounds S = [fullChoice bounds S] :=
  ite_eq_left h

/-- The choices taken from a non-empty set `S`, when the full choice fails the test. Let `k` be the
last key of `S`. A choice is taken from `S` exactly when it is `counts` with the count
`lastCount test bounds counts k` of `k`, for a choice `counts` of positive counts of the other keys
of `S` and a positive count of `k`. -/
theorem mem_takenFrom_iff (hfull : test (fullChoice bounds S) = false) {k : κ}
    (hk : S.getLast? = some k) (n : κ → Nat) :
    n ∈ takenFrom test bounds S ↔
      ∃ counts ∈ choicesFrom bounds S.dropLast, 0 < lastCount test bounds counts k ∧
        Fun.update counts k (lastCount test bounds counts k) = n := by
  rw [takenFrom, ite_eq_right (Bool.eq_false_iff.mp hfull), hk]
  dsimp only
  rw [List.mem_map]
  refine exists_congr fun counts => ?_
  rw [List.mem_filter, decide_eq_true_iff, and_assoc]

/-- The order of the choices taken from one set without duplicates: of two of them, the one that
comes first has the greater count at the first key of the set at which they differ. -/
theorem pairwise_takenFrom (hnd : S.Nodup) :
    (takenFrom test bounds S).Pairwise (GreaterFirst S) := by
  unfold takenFrom
  split
  next => exact List.pairwise_singleton _ _
  next =>
    split
    next => exact List.Pairwise.nil
    next k hk =>
      have hS := ListLast.dropLast_append_of_getLast? hk
      obtain ⟨hdrop, hlast⟩ := ListLast.nodup_dropLast_and_not_mem hnd hk
      refine List.pairwise_map.mpr (((pairwise_choicesFrom bounds hdrop).filter _).imp ?_)
      intro n n' ⟨pre, y, post, hsplit, hpre, hlt⟩
      have hne : ∀ z ∈ S.dropLast, z ≠ k := fun z hz h => hlast (h ▸ hz)
      have hmem : ∀ z ∈ pre, z ∈ S.dropLast := fun z hz => hsplit ▸ List.mem_append_left _ hz
      have hy : y ≠ k := hne y (hsplit ▸ List.mem_append_right _ List.mem_cons_self)
      refine ⟨pre, y, post ++ [k], ?_, fun z hz => ?_, ?_⟩
      · rw [← hS, hsplit, List.append_assoc]
        rfl
      · rw [Fun.update_of_ne (hne z (hmem z hz)), Fun.update_of_ne (hne z (hmem z hz))]
        exact hpre z hz
      · rw [Fun.update_of_ne hy, Fun.update_of_ne hy]
        exact hlt

/-! ## The taken choices and all choices -/

/-- A choice taken from a set. Let `S` be a non-empty set without duplicates, with a positive
greatest count of each key. Then a choice that is taken from `S` passes the test, has a positive
count at exactly the keys of `S`, and has at most the greatest count of each key. -/
theorem of_mem_takenFrom (hnd : S.Nodup) (hne : S ≠ []) (hbounds : ∀ k ∈ S, 0 < bounds k)
    {n : κ → Nat} (h : n ∈ takenFrom test bounds S) :
    test n = true ∧ (∀ k, 0 < n k ↔ k ∈ S) ∧ ∀ k, n k ≤ bounds k := by
  cases hfull : test (fullChoice bounds S) with
  | true =>
    rw [takenFrom_of_full hfull] at h
    rw [List.mem_singleton.mp h]
    refine ⟨hfull, fun k => ?_, fun k => ?_⟩ <;> by_cases hk : k ∈ S
    · rw [fullChoice_of_mem hk]
      exact iff_of_true (hbounds k hk) hk
    · rw [fullChoice_of_not_mem hk]
      exact iff_of_false (Nat.lt_irrefl 0) hk
    · exact Nat.le_of_eq (fullChoice_of_mem hk)
    · rw [fullChoice_of_not_mem hk]
      exact Nat.zero_le _
  | false =>
    have hlast := List.getLast?_eq_some_getLast hne
    obtain ⟨counts, hcounts, hpos, rfl⟩ := (mem_takenFrom_iff hfull hlast n).mp h
    have hS := ListLast.dropLast_append_of_getLast? hlast
    obtain ⟨hdrop, _⟩ := ListLast.nodup_dropLast_and_not_mem hnd hlast
    obtain ⟨hin, hout⟩ := (mem_choicesFrom_iff bounds hdrop counts).mp hcounts
    have hmem : ∀ k, k ∈ S ↔ k ∈ S.dropLast ∨ k = S.getLast hne := fun k => by
      rw [← List.mem_singleton (a := k), ← List.mem_append, hS]
    refine ⟨DownwardSearch.greatest_spec_of_pos hpos, fun k => ?_, fun k => ?_⟩ <;>
      by_cases hk : k = S.getLast hne
    · rw [hk, Fun.update_self]
      exact iff_of_true hpos (List.getLast_mem hne)
    · rw [Fun.update_of_ne hk, hmem, or_iff_left hk]
      refine ⟨fun h => Decidable.byContradiction fun hnot => ?_, fun h => (hin k h).1⟩
      rw [hout k hnot] at h
      exact Nat.lt_irrefl 0 h
    · rw [hk, Fun.update_self]
      exact DownwardSearch.greatest_le _ _
    · rw [Fun.update_of_ne hk]
      by_cases hkd : k ∈ S.dropLast
      · exact (hin k hkd).2
      · rw [hout k hkd]
        exact Nat.zero_le _

/-- A taken choice. Let the list of keys have no duplicate, and let the greatest count of each key
of the list be positive. Then a choice that the wallet takes passes the test, has a positive count
at some key and at no key outside the list, and has at most the greatest count of each key. -/
theorem of_mem_taken (hnd : keys.Nodup) (hbounds : ∀ k ∈ keys, 0 < bounds k) {n : κ → Nat}
    (h : n ∈ taken test bounds keys) :
    test n = true ∧ (∃ k, 0 < n k) ∧ (∀ k, 0 < n k → k ∈ keys) ∧ ∀ k, n k ≤ bounds k := by
  obtain ⟨S, hS, hn⟩ := List.mem_flatMap.mp h
  obtain ⟨hsub, hne⟩ := mem_sourceSets_iff.mp hS
  obtain ⟨htest, hpos, hle⟩ := of_mem_takenFrom (hsub.nodup hnd) hne
    (fun k hk => hbounds k (hsub.subset hk)) hn
  obtain ⟨k, hk⟩ := List.exists_mem_of_ne_nil S hne
  exact ⟨htest, ⟨k, (hpos k).mpr hk⟩, fun j hj => hsub.subset ((hpos j).mp hj), hle⟩

/-- The choices taken from a set cover the choices of the set that pass the test. Let `S` be a
non-empty set without duplicates. Let `n` pass the test, have a positive count at exactly the keys
of `S`, and have at most the greatest count of each key. Then `n` is at most some choice that is
taken from `S`, with the same sources. -/
theorem exists_mem_takenFrom (hnd : S.Nodup) (hne : S ≠ []) {n : κ → Nat}
    (hpos : ∀ k, 0 < n k ↔ k ∈ S) (hle : ∀ k, n k ≤ bounds k) (htest : test n = true) :
    ∃ n' ∈ takenFrom test bounds S, LeSameSources n n' := by
  suffices h : ∃ n' ∈ takenFrom test bounds S, (∀ k, n k ≤ n' k) ∧ ∀ k, n k = 0 → n' k = 0 from
    have ⟨n', hn', hle', hzero'⟩ := h
    ⟨n', hn', .of_le hle' fun k hk => Nat.pos_of_ne_zero fun hz =>
      Nat.ne_of_gt hk (hzero' k hz)⟩
  have hzero : ∀ k, k ∉ S → n k = 0 := fun k hk =>
    Nat.eq_zero_of_not_pos fun h => hk ((hpos k).mp h)
  have hnotMem : ∀ k, n k = 0 → k ∉ S := fun k hk h => by
    have := (hpos k).mpr h
    omega
  cases hfull : test (fullChoice bounds S) with
  | true =>
    refine ⟨fullChoice bounds S, ?_, fun k => ?_, fun k hk => fullChoice_of_not_mem (hnotMem k hk)⟩
    · rw [takenFrom_of_full hfull]
      exact List.mem_singleton_self _
    · by_cases hk : k ∈ S
      · rw [fullChoice_of_mem hk]
        exact hle k
      · rw [hzero k hk]
        exact Nat.zero_le _
  | false =>
    have hlast := List.getLast?_eq_some_getLast hne
    have hS := ListLast.dropLast_append_of_getLast? hlast
    obtain ⟨hdrop, hnotLast⟩ := ListLast.nodup_dropLast_and_not_mem hnd hlast
    let k := S.getLast hne
    have hkS : k ∈ S := List.getLast_mem hne
    have hne' : ∀ j ∈ S.dropLast, j ≠ k := fun j hj h =>
      hnotLast ((congrArg (· ∈ S.dropLast) h).mp hj)
    have hrestore : Fun.update (Fun.update n k 0) k (n k) = n :=
      (Fun.update_update n k 0 (n k)).trans (Fun.update_eq_self n k)
    have hcounts : Fun.update n k 0 ∈ choicesFrom bounds S.dropLast := by
      refine (mem_choicesFrom_iff bounds hdrop _).mpr ⟨fun j hj => ?_, fun j hj => ?_⟩
      · rw [Fun.update_of_ne (hne' j hj)]
        exact ⟨(hpos j).mpr (List.dropLast_subset S hj), hle j⟩
      · by_cases hjk : j = k
        · rw [hjk, Fun.update_self]
        · rw [Fun.update_of_ne hjk]
          refine hzero j fun hjS => ?_
          rw [← hS] at hjS
          exact (List.mem_append.mp hjS).elim hj fun h => hjk (List.mem_singleton.mp h)
    have hge : n k ≤ lastCount test bounds (Fun.update n k 0) k := by
      apply Nat.le_of_not_lt
      intro hlt
      have hfail : test (Fun.update (Fun.update n k 0) k (n k)) = false :=
        DownwardSearch.eq_false_of_greatest_lt hlt (hle k)
      rw [hrestore, htest] at hfail
      nomatch hfail
    refine ⟨_, (mem_takenFrom_iff hfull hlast _).mpr ⟨_, hcounts,
      Nat.lt_of_lt_of_le ((hpos k).mpr hkS) hge, rfl⟩, fun j => ?_, fun j hj => ?_⟩
    · by_cases hjk : j = k
      · rw [hjk]
        rw [Fun.update_self]
        exact hge
      · rw [Fun.update_of_ne hjk, Fun.update_of_ne hjk]
        exact Nat.le_refl _
    · have hjk : j ≠ k := fun h => hnotMem j hj (h ▸ hkS)
      rw [Fun.update_of_ne hjk, Fun.update_of_ne hjk]
      exact hj

/-- The taken choices cover the choices with a positive count that pass the test.

Hypotheses: the list of keys has no duplicate; the choice `n` passes the test, has a positive count
at some key and at no key outside the list, and has at most the greatest count of each key.

Conclusion: `n` is at most some choice that the wallet takes, with the same sources. -/
theorem exists_mem_taken (hnd : keys.Nodup) {n : κ → Nat} (hsome : ∃ k, 0 < n k)
    (hkeys : ∀ k, 0 < n k → k ∈ keys) (hle : ∀ k, n k ≤ bounds k) (htest : test n = true) :
    ∃ n' ∈ taken test bounds keys, LeSameSources n n' := by
  have hS : ∀ k, 0 < n k ↔ k ∈ sources keys n := fun k =>
    ⟨fun h => mem_sources_iff.mpr ⟨hkeys k h, h⟩, fun h => (mem_sources_iff.mp h).2⟩
  obtain ⟨k, hk⟩ := hsome
  have hne := List.ne_nil_of_mem ((hS k).mp hk)
  obtain ⟨n', hn', hcover⟩ := exists_mem_takenFrom (hnd.filter _) hne hS hle htest
  exact ⟨n', List.mem_flatMap.mpr ⟨_, mem_sourceSets_iff.mpr ⟨List.filter_sublist, hne⟩, hn'⟩,
    hcover⟩

end CountChoices

end InputSelection
