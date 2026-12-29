import InputSelection.FunctionUpdate

/-!
# The choices of counts for a list of keys

This module defines the choices of counts for a list of keys with a greatest count for each key
(`CountChoices.choicesFrom`), and the order of these choices (`CountChoices.GreaterFirst`). A key is
an element of a type with decidable equality, for example a value pool. A choice of counts has a
count of at least 1 for each key of the list, and the count 0 for every other key.

The comparison `CountChoices.GreaterFirst` is decidable. The module holds these laws of it:

* the comparison for a list with a first key (`CountChoices.greaterFirst_cons_iff`);
* no counts come before themselves (`CountChoices.not_greaterFirst_self`), and the comparison is
  transitive (`CountChoices.GreaterFirst.trans`);
* of two counts, one comes before the other, or the two have the same count at each key of the list
  (`CountChoices.greaterFirst_or_greaterFirst_or_eq`);
* the comparison depends on the counts at the keys of the list alone
  (`CountChoices.GreaterFirst.congr`), and it stays the same for a longer list when the counts are
  the same at every other key (`CountChoices.GreaterFirst.of_sublist`).

The module holds these theorems, for a list of keys without duplicates:

* counts are a choice exactly when the count of each key of the list is from 1 to its greatest
  count, and the count of every other key is 0 (`CountChoices.mem_choicesFrom_iff`);
* of two choices, the one that comes first has the greater count at the first key of the list at
  which they differ (`CountChoices.pairwise_choicesFrom`);
* no choice comes twice (`CountChoices.nodup_choicesFrom`);
* the choices with a property are the same for smaller greatest counts, when no choice with the
  property is above them (`CountChoices.filter_choicesFrom_eq`).

The number of the choices is the product of the greatest counts, for every list of keys
(`CountChoices.length_choicesFrom`).

No definition or theorem of this module names a particular value pool or a particular input class.
-/

namespace InputSelection

namespace CountChoices

variable {κ : Type}

/-! ## The comparison of counts -/

/-- The order of the choices for a list of keys. The argument `keys` is the list, and `n` and `n'`
are counts. The proposition is that `n'` has a smaller count than `n` at the first key of `keys` at
which the two differ: `keys` is `pre ++ y :: post`, `n` and `n'` have the same count at each key of
`pre`, and `n' y < n y`. -/
def GreaterFirst (keys : List κ) (n n' : κ → Nat) : Prop :=
  ∃ pre y post, keys = pre ++ y :: post ∧ (∀ z ∈ pre, n z = n' z) ∧ n' y < n y

/-- No counts come before any counts for the empty list of keys. -/
theorem not_greaterFirst_nil (n n' : κ → Nat) : ¬ GreaterFirst [] n n' := by
  intro ⟨pre, y, post, h, _⟩
  cases pre <;> nomatch h

/-- The comparison for a list with a first key. The counts `n` come before `n'` for `y :: rest`
exactly when `n` has the greater count at `y`, or the two have the same count at `y` and `n` comes
before `n'` for `rest`. -/
theorem greaterFirst_cons_iff {y : κ} {rest : List κ} {n n' : κ → Nat} :
    GreaterFirst (y :: rest) n n' ↔ n' y < n y ∨ n y = n' y ∧ GreaterFirst rest n n' := by
  constructor
  · intro ⟨pre, z, post, hkeys, hpre, hlt⟩
    cases pre with
    | nil =>
      rw [(List.cons.inj hkeys).1]
      exact Or.inl hlt
    | cons w pre =>
      obtain ⟨hw, hrest⟩ := List.cons.inj hkeys
      rw [hw]
      exact Or.inr ⟨hpre w List.mem_cons_self, pre, z, post, hrest,
        fun x hx => hpre x (List.mem_cons_of_mem w hx), hlt⟩
  · rintro (hlt | ⟨heq, pre, z, post, hrest, hpre, hlt⟩)
    · exact ⟨[], y, rest, rfl, fun _ h => absurd h List.not_mem_nil, hlt⟩
    · refine ⟨y :: pre, z, post, by rw [hrest]; rfl, fun x hx => ?_, hlt⟩
      cases List.mem_cons.mp hx with
      | inl hxy => rw [hxy, heq]
      | inr hx => exact hpre x hx

/-- `GreaterFirst` is decidable. The instance recurses on the list of keys, so `decide` can evaluate
it. -/
instance decidableGreaterFirst (n n' : κ → Nat) : ∀ keys, Decidable (GreaterFirst keys n n')
  | [] => .isFalse (not_greaterFirst_nil n n')
  | _ :: rest =>
    have := decidableGreaterFirst n n' rest
    decidable_of_iff _ greaterFirst_cons_iff.symm

/-- No counts come before themselves. -/
theorem not_greaterFirst_self (keys : List κ) (n : κ → Nat) : ¬ GreaterFirst keys n n :=
  fun ⟨_, _, _, _, _, hlt⟩ => Nat.lt_irrefl _ hlt

/-- The comparison depends on the counts at the keys of the list alone. Let `m` have the counts of
`n` at each key of the list, and let `m'` have those of `n'`. If `n` comes before `n'`, then `m`
comes before `m'`. -/
theorem GreaterFirst.congr {keys : List κ} {n n' m m' : κ → Nat} (h : GreaterFirst keys n n')
    (hm : ∀ k ∈ keys, n k = m k) (hm' : ∀ k ∈ keys, n' k = m' k) : GreaterFirst keys m m' := by
  obtain ⟨pre, y, post, hkeys, hpre, hlt⟩ := h
  have hy : y ∈ keys := hkeys ▸ List.mem_append_right _ List.mem_cons_self
  refine ⟨pre, y, post, hkeys, fun z hz => ?_, by rw [← hm y hy, ← hm' y hy]; exact hlt⟩
  have hz' : z ∈ keys := hkeys ▸ List.mem_append_left _ hz
  rw [← hm z hz', ← hm' z hz']
  exact hpre z hz

/-- The comparison is transitive: if `n` comes before `n'` and `n'` before `n''`, then `n` comes
before `n''`. -/
theorem GreaterFirst.trans {keys : List κ} {n n' n'' : κ → Nat} (h : GreaterFirst keys n n')
    (h' : GreaterFirst keys n' n'') : GreaterFirst keys n n'' := by
  induction keys with
  | nil => exact absurd h (not_greaterFirst_nil _ _)
  | cons y rest ih =>
    rw [greaterFirst_cons_iff] at h h' ⊢
    rcases h with h | ⟨heq, h⟩ <;> rcases h' with h' | ⟨heq', h'⟩
    · exact Or.inl (Nat.lt_trans h' h)
    · exact Or.inl (heq' ▸ h)
    · exact Or.inl (heq ▸ h')
    · exact Or.inr ⟨heq.trans heq', ih h h'⟩

/-- Of two counts, one comes before the other, or the two have the same count at each key of the
list. -/
theorem greaterFirst_or_greaterFirst_or_eq (keys : List κ) (n n' : κ → Nat) :
    GreaterFirst keys n n' ∨ GreaterFirst keys n' n ∨ ∀ k ∈ keys, n k = n' k := by
  induction keys with
  | nil => exact Or.inr (Or.inr fun _ h => absurd h List.not_mem_nil)
  | cons y rest ih =>
    rw [greaterFirst_cons_iff, greaterFirst_cons_iff]
    rcases Nat.lt_trichotomy (n y) (n' y) with h | heq | h
    · exact Or.inr (Or.inl (Or.inl h))
    · rcases ih with h | h | h
      · exact Or.inl (Or.inr ⟨heq, h⟩)
      · exact Or.inr (Or.inl (Or.inr ⟨heq.symm, h⟩))
      · refine Or.inr (Or.inr fun k hk => ?_)
        cases List.mem_cons.mp hk with
        | inl hky => rw [hky, heq]
        | inr hk => exact h k hk
    · exact Or.inl (Or.inl h)

/-- The comparison for a longer list of keys. Let `keys` be a sublist of `keys'`, which has no
duplicate, and let `n` and `n'` have the same count at every key that is not in `keys`. If `n` comes
before `n'` for `keys`, then it does so for `keys'`. -/
theorem GreaterFirst.of_sublist [DecidableEq κ] {keys keys' : List κ} {n n' : κ → Nat}
    (h : GreaterFirst keys n n') (hsub : keys.Sublist keys') (hnd : keys'.Nodup)
    (hout : ∀ k, k ∉ keys → n k = n' k) : GreaterFirst keys' n n' := by
  induction hsub with
  | slnil => exact h
  | cons y hsub ih =>
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    exact greaterFirst_cons_iff.mpr
      (Or.inr ⟨hout y fun hmem => hy (hsub.subset hmem), ih h hrest hout⟩)
  | cons_cons y hsub ih =>
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    refine greaterFirst_cons_iff.mpr ((greaterFirst_cons_iff.mp h).imp id fun ⟨heq, h⟩ =>
      ⟨heq, ih h hrest fun k hk => ?_⟩)
    by_cases hky : k = y
    · rw [hky, heq]
    · exact hout k fun hmem => (List.mem_cons.mp hmem).elim hky hk

/-! ## The choices -/

variable [DecidableEq κ]

/-- The choices of counts for a list of keys. The argument `bounds` holds the greatest count of each
key, and `keys` is the list of keys. The result holds all counts that are from 1 to `bounds y` at
each key `y` of `keys` and 0 at every other key. The result lists them from the greatest down: the
counts of the first key of `keys` from `bounds` of it down to 1, and for each of these counts the
choices for the rest of `keys` in the same order. For the empty list, the result holds the counts 0
alone. -/
def choicesFrom (bounds : κ → Nat) : List κ → List (κ → Nat)
  | [] => [fun _ => 0]
  | y :: rest => (List.range' 1 (bounds y)).reverse.flatMap fun k =>
      (choicesFrom bounds rest).map fun n => Fun.update n y k

/-- Counts are a choice for a list of keys without duplicates exactly when the count is from 1 to
`bounds y` at each key `y` of the list, and 0 at every other key. -/
theorem mem_choicesFrom_iff (bounds : κ → Nat) :
    ∀ {keys : List κ}, keys.Nodup → ∀ n : κ → Nat,
      n ∈ choicesFrom bounds keys ↔
        (∀ y ∈ keys, 1 ≤ n y ∧ n y ≤ bounds y) ∧ ∀ y, y ∉ keys → n y = 0
  | [], _, n => by
    rw [choicesFrom, List.mem_singleton]
    constructor
    · intro h
      exact ⟨fun _ hy => absurd hy List.not_mem_nil, fun y _ => by rw [h]⟩
    · intro ⟨_, hzero⟩
      funext y
      exact hzero y List.not_mem_nil
  | y :: rest, hnd, n => by
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    have ih := mem_choicesFrom_iff bounds hrest
    rw [choicesFrom, List.mem_flatMap]
    constructor
    · intro ⟨k, hk, hmem⟩
      rw [List.mem_reverse, List.mem_range'_1] at hk
      obtain ⟨n', hn', hupd⟩ := List.mem_map.mp hmem
      obtain ⟨hin, hout⟩ := (ih n').mp hn'
      rw [← hupd]
      refine ⟨fun z hz => ?_, fun z hz => ?_⟩
      · by_cases hzy : z = y
        · rw [hzy, Fun.update_self]
          omega
        · rw [Fun.update_of_ne hzy]
          exact hin z ((List.mem_cons.mp hz).resolve_left hzy)
      · have hzy : z ≠ y := fun h => hz (h ▸ List.mem_cons_self)
        rw [Fun.update_of_ne hzy]
        exact hout z fun h => hz (List.mem_cons_of_mem y h)
    · intro ⟨hin, hout⟩
      have hyk := hin y List.mem_cons_self
      refine ⟨n y, ?_, ?_⟩
      · rw [List.mem_reverse, List.mem_range'_1]
        omega
      · refine List.mem_map.mpr ⟨Fun.update n y 0, (ih _).mpr ⟨fun z hz => ?_, fun z hz => ?_⟩,
          (Fun.update_update n y 0 (n y)).trans (Fun.update_eq_self n y)⟩
        · have hzy : z ≠ y := fun h => hy (h ▸ hz)
          rw [Fun.update_of_ne hzy]
          exact hin z (List.mem_cons_of_mem y hz)
        · by_cases hzy : z = y
          · rw [hzy, Fun.update_self]
          · rw [Fun.update_of_ne hzy]
            exact hout z fun h => (List.mem_cons.mp h).elim hzy hz

/-- The choices for a list of keys without duplicates come from the greatest down: of two choices,
the one that comes first has the greater count at the first key of the list at which they differ.
-/
theorem pairwise_choicesFrom (bounds : κ → Nat) :
    ∀ {keys : List κ}, keys.Nodup →
      (choicesFrom bounds keys).Pairwise (GreaterFirst keys)
  | [], _ => List.pairwise_singleton _ _
  | y :: rest, hnd => by
    obtain ⟨hy, hrest⟩ := List.nodup_cons.mp hnd
    have ih := pairwise_choicesFrom bounds hrest
    rw [choicesFrom, List.pairwise_flatMap, List.pairwise_reverse]
    constructor
    · intro k _
      rw [List.pairwise_map]
      refine ih.imp fun {n n'} ⟨pre, z, post, hsplit, hpre, hlt⟩ => ?_
      have hzy : z ≠ y := fun h => hy (by
        rw [← h, hsplit]
        exact List.mem_append_right _ List.mem_cons_self)
      refine ⟨y :: pre, z, post, by rw [hsplit]; rfl, fun w hw => ?_, ?_⟩
      · cases List.mem_cons.mp hw with
        | inl hwy => rw [hwy, Fun.update_self, Fun.update_self]
        | inr hwpre =>
          have hwy : w ≠ y := fun h => hy (by
            rw [← h, hsplit]
            exact List.mem_append_left _ hwpre)
          rw [Fun.update_of_ne hwy, Fun.update_of_ne hwy]
          exact hpre w hwpre
      · rw [Fun.update_of_ne hzy, Fun.update_of_ne hzy]
        exact hlt
    · refine (List.pairwise_lt_range' (s := 1) (n := bounds y)).imp fun {k k'} hkk' => ?_
      intro n hn n' hn'
      obtain ⟨m, _, hm⟩ := List.mem_map.mp hn
      obtain ⟨m', _, hm'⟩ := List.mem_map.mp hn'
      refine ⟨[], y, rest, rfl, fun _ h => absurd h List.not_mem_nil, ?_⟩
      rw [← hm, ← hm', Fun.update_self, Fun.update_self]
      exact hkk'

/-- The choices for a list of keys without duplicates hold no choice twice. -/
theorem nodup_choicesFrom (bounds : κ → Nat) {keys : List κ} (hnd : keys.Nodup) :
    (choicesFrom bounds keys).Nodup :=
  (pairwise_choicesFrom bounds hnd).imp fun {n n'} h heq => by
    rw [heq] at h
    exact not_greaterFirst_self keys n' h

/-- The number of the choices for a list of keys: the product of the greatest counts of the keys. -/
theorem length_choicesFrom (bounds : κ → Nat) :
    ∀ keys : List κ, (choicesFrom bounds keys).length = (keys.map bounds).prod
  | [] => rfl
  | y :: rest => by
    rw [choicesFrom, List.length_flatMap, List.map_cons, List.prod_cons,
      ← length_choicesFrom bounds rest,
      List.map_congr_left (g := fun _ => (choicesFrom bounds rest).length)
        fun _ _ => List.length_map _,
      List.map_const', List.sum_replicate_nat, List.length_reverse, List.length_range']

/-- The choices with a property, for smaller greatest counts. Let the list of keys have no
duplicate, and let `bounds' k` be at most `bounds k` at each key `k`. Let every choice for `bounds`
with the property `P` have at most the count `bounds' k` at each key `k`. Then the choices with the
property `P` are the same for `bounds` and for `bounds'`, in the same order. -/
theorem filter_choicesFrom_eq {bounds bounds' : κ → Nat} {keys : List κ} {P : (κ → Nat) → Bool}
    (hnd : keys.Nodup) (hbounds : ∀ k ∈ keys, bounds' k ≤ bounds k)
    (hP : ∀ n ∈ choicesFrom bounds keys, P n = true → ∀ k ∈ keys, n k ≤ bounds' k) :
    (choicesFrom bounds keys).filter P = (choicesFrom bounds' keys).filter P := by
  refine List.Perm.eq_of_pairwise (le := GreaterFirst keys)
    (fun n _ _ _ h h' => absurd (h.trans h') (not_greaterFirst_self keys n))
    ((pairwise_choicesFrom bounds hnd).filter _) ((pairwise_choicesFrom bounds' hnd).filter _)
    ((List.perm_ext_iff_of_nodup ((nodup_choicesFrom bounds hnd).filter _)
      ((nodup_choicesFrom bounds' hnd).filter _)).mpr fun n => ?_)
  rw [List.mem_filter, List.mem_filter]
  refine and_congr_left fun hn => ⟨fun h => ?_, fun h => ?_⟩
  · have hle := hP n h hn
    rw [mem_choicesFrom_iff _ hnd] at h ⊢
    exact ⟨fun k hk => ⟨(h.1 k hk).1, hle k hk⟩, h.2⟩
  · rw [mem_choicesFrom_iff _ hnd] at h ⊢
    exact ⟨fun k hk => ⟨(h.1 k hk).1, Nat.le_trans (h.1 k hk).2 (hbounds k hk)⟩, h.2⟩

end CountChoices

end InputSelection
