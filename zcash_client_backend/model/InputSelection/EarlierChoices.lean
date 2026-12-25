import InputSelection.OneSourceSound

/-!
# The choices of earlier counts of an attempt, and the test that leaves out a choice

The source value pools of an attempt are in the pool order (`PoolSet.members`). The last of them is
the last value pool of the attempt (`Attempt.lastPool?`), and the others are its earlier value pools
(`Attempt.earlierPools`). In an attempt with several source value pools, the wallet takes the most
valuable notes of each earlier value pool, and goes through every choice of their counts. A choice
of earlier counts is note counts with a count from 1 to the length of the list by value
in each earlier value pool, and 0 in every other value pool. The wallet goes through the choices
from the greatest down: the counts of the first earlier value pool downward, and for each of them
the choices of the other earlier value pools in the same order (`NoteCounts.choicesFrom`,
`SearchContext.earlierChoices`).

The wallet leaves out a choice if every listed change mode breaks the limits with the earlier
counts of the choice and one note of the last value pool (`SearchContext.ChoiceLeftOut`). The test
is `SearchContext.BreaksAllAt` of the module `OneSourceAttempt` for those counts. The choices
that the wallet does not leave out are `SearchContext.keptChoices`. The arguments of every
definition are the note lists, the fixed context and the attempt; no argument is the view.

The module holds these theorems:

* the earlier value pools are the source value pools other than the last value pool, each once
  (`Attempt.members_eq_earlierPools_append`, `Attempt.mem_earlierPools_iff`,
  `Attempt.nodup_earlierPools`), and an attempt with an earlier value pool has at least two source
  value pools (`Attempt.two_le_card_of_earlierPools_ne_nil`);
* the choices for a list of value pools without duplicates: note counts are a choice exactly when
  its count is from 1 to the bound in each value pool of the list and 0 elsewhere
  (`NoteCounts.mem_choicesFrom_iff`); of two choices, the one that comes first has the greater
  count at the first value pool of the list where they differ (`NoteCounts.pairwise_choicesFrom`);
  no choice comes twice (`NoteCounts.nodup_choicesFrom`);
* the same for the choices of earlier counts of an attempt of the list, with the bound the lesser of
  the cap and the number of eligible notes, for lists that agree with the view
  (`SearchContext.mem_earlierChoices_iff`, `SearchContext.pairwise_earlierChoices`,
  `SearchContext.nodup_earlierChoices`);
* the test that leaves out a choice is safe: under a size estimate that does not fall as the
  numbers of a layout grow, no spend counts with the earlier counts of a choice that the wallet
  leaves out and at least one note of the last value pool is within the limits in a listed change
  mode (`SearchContext.not_withinLimits_of_choiceLeftOut`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The earlier value pools and the last value pool -/

namespace Attempt

/-- The earlier value pools of an attempt. The argument `a` is the attempt. The source value pools
of `a` in the pool order are `a.sources.members`. The last of them is the last value pool of `a`,
and the others are the earlier value pools of `a`. The result is `a.sources.members.dropLast`: the
earlier value pools in the pool order. -/
def earlierPools (a : Attempt) : List Pool :=
  a.sources.members.dropLast

/-- The last value pool of an attempt. The argument `a` is the attempt. The result is
`a.sources.members.getLast?`: the last source value pool of `a` in the pool order, or `none` when
`a` has no source value pool. -/
def lastPool? (a : Attempt) : Option Pool :=
  a.sources.members.getLast?

variable {a : Attempt} {x : Pool}

/-- The source value pools of an attempt with the last value pool `x` are its earlier value pools
followed by `x`. -/
theorem members_eq_earlierPools_append (h : a.lastPool? = some x) :
    a.sources.members = a.earlierPools ++ [x] := by
  obtain ⟨ys, hys⟩ := List.getLast?_eq_some_iff.mp h
  rw [earlierPools, hys, List.dropLast_concat]

/-- The last value pool is a source value pool of the attempt. -/
theorem source_of_lastPool? (h : a.lastPool? = some x) : a.sources x = true := by
  rw [← PoolSet.mem_members_iff, members_eq_earlierPools_append h]
  exact List.mem_append_right _ List.mem_cons_self

/-- The earlier value pools of an attempt are listed once each. -/
theorem nodup_earlierPools (a : Attempt) : a.earlierPools.Nodup :=
  (a.sources.nodup_members).sublist (List.dropLast_sublist _)

/-- The earlier value pools of an attempt with the last value pool `x` are the source value pools of
the attempt other than `x`. -/
theorem mem_earlierPools_iff (h : a.lastPool? = some x) (y : Pool) :
    y ∈ a.earlierPools ↔ a.sources y = true ∧ y ≠ x := by
  have hnd := a.sources.nodup_members
  rw [members_eq_earlierPools_append h, List.nodup_append] at hnd
  obtain ⟨_, _, hdisj⟩ := hnd
  rw [← PoolSet.mem_members_iff, members_eq_earlierPools_append h, List.mem_append,
    List.mem_singleton]
  constructor
  · intro hy
    exact ⟨Or.inl hy, hdisj y hy x List.mem_cons_self⟩
  · intro ⟨hy, hne⟩
    exact hy.resolve_right hne

/-- An attempt with the last value pool `x` and an earlier value pool has at least two source
value pools. -/
theorem two_le_card_of_earlierPools_ne_nil (h : a.lastPool? = some x) (hne : a.earlierPools ≠ []) :
    2 ≤ a.sources.card := by
  have hlen := List.length_pos_iff.mpr hne
  rw [PoolSet.card, members_eq_earlierPools_append h, List.length_append, List.length_singleton]
  omega

end Attempt

/-! ## The choices of counts for a list of value pools -/

namespace NoteCounts

/-- The choices of counts for a list of value pools. The argument `bounds` holds the greatest count
of each value pool, and `pools` is the list of value pools. The result holds all note counts with
a count from 1 to `bounds y` in each value pool `y` of `pools` and 0 in every other value
pool. The result lists them from the greatest down: the counts of the first value pool of `pools`
from `bounds` of it down to 1, and for each of these counts the choices for the rest of `pools` in
the same order. For the empty list, the result holds the note counts 0 alone. -/
def choicesFrom (bounds : Pool → Nat) : List Pool → List NoteCounts
  | [] => [fun _ => 0]
  | y :: rest => (List.range' 1 (bounds y)).reverse.flatMap fun k =>
      (choicesFrom bounds rest).map fun n => Fun.update n y k

/-- The order of the choices for a list of value pools. The argument `pools` is the list, and `n`
and `n'` are note counts. The proposition is that `n'` has a smaller count than `n` at the first
value pool of `pools` at which the two differ: `pools` is `pre ++ y :: post`, `n` and `n'` have the
same count in each value pool of `pre`, and `n' y < n y`. -/
def GreaterFirst (pools : List Pool) (n n' : NoteCounts) : Prop :=
  ∃ pre y post, pools = pre ++ y :: post ∧ (∀ z ∈ pre, n z = n' z) ∧ n' y < n y

/-- Note counts are a choice for a list of value pools without duplicates exactly when its count
is from 1 to `bounds y` in each value pool `y` of the list, and 0 in every other value pool. -/
theorem mem_choicesFrom_iff (bounds : Pool → Nat) :
    ∀ {pools : List Pool}, pools.Nodup → ∀ n : NoteCounts,
      n ∈ choicesFrom bounds pools ↔
        (∀ y ∈ pools, 1 ≤ n y ∧ n y ≤ bounds y) ∧ ∀ y, y ∉ pools → n y = 0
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

/-- The choices for a list of value pools without duplicates come from the greatest down: of two
choices, the one that comes first has the greater count at the first value pool of the list at
which they differ. -/
theorem pairwise_choicesFrom (bounds : Pool → Nat) :
    ∀ {pools : List Pool}, pools.Nodup →
      (choicesFrom bounds pools).Pairwise (GreaterFirst pools)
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

/-- The choices for a list of value pools without duplicates hold no choice twice. -/
theorem nodup_choicesFrom (bounds : Pool → Nat) {pools : List Pool} (hnd : pools.Nodup) :
    (choicesFrom bounds pools).Nodup :=
  (pairwise_choicesFrom bounds hnd).imp fun {n n'} ⟨_, y, _, _, _, hlt⟩ heq => by
    rw [heq] at hlt
    exact Nat.lt_irrefl _ hlt

end NoteCounts

/-! ## The choices of earlier counts of an attempt -/

namespace SearchContext

/-- The choices of earlier counts of an attempt. The argument `sc` is the fixed context, `lists` is
the note lists of the search, and `a` is the attempt. The result is
`NoteCounts.choicesFrom bounds a.earlierPools` with the bound
`(lists.eligibleByValue sc.params a.locks y).length` for each value pool `y`. It holds all note
counts with a count from 1 to the length of the list by value of each earlier value pool and
0 in every other value pool, from the greatest down. -/
def earlierChoices (sc : SearchContext) (lists : SearchLists) (a : Attempt) : List NoteCounts :=
  NoteCounts.choicesFrom (fun y => (lists.eligibleByValue sc.params a.locks y).length)
    a.earlierPools

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}

/-- The choices of earlier counts of an attempt of the list.

Hypotheses: the lists agree with the view, `a` is an attempt of the list, and `x` is its last value
pool.

Conclusion: the note counts `n` are a choice of earlier counts of `a` exactly when, in each source
value pool `y` of `a` other than `x`, the count `n y` is from 1 to the lesser of the cap of `y` and
the number of eligible notes of `a` in `y`, and `n` has the count 0 in `x` and in every value pool
that is not a source value pool of `a`. -/
theorem mem_earlierChoices_iff (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hlast : a.lastPool? = some x) (n : NoteCounts) :
    n ∈ sc.earlierChoices lists a ↔
      (∀ y, a.sources y = true → y ≠ x →
        1 ≤ n y ∧ n y ≤ min (sc.cap y)
          ((v.attemptEligible sc.params.floor a.sources a.locks a.outputs).notes
          y).length) ∧
      ∀ y, (a.sources y = false ∨ y = x) → n y = 0 := by
  rw [earlierChoices, NoteCounts.mem_choicesFrom_iff _ a.nodup_earlierPools]
  constructor
  · intro ⟨hin, hout⟩
    refine ⟨fun y hy hne => ?_, fun y hy => hout y fun hmem => ?_⟩
    · rw [← length_eligibleByValue_of_mem_attempts hagree ha hy]
      exact hin y ((Attempt.mem_earlierPools_iff hlast y).mpr ⟨hy, hne⟩)
    · obtain ⟨hsrc, hne⟩ := (Attempt.mem_earlierPools_iff hlast y).mp hmem
      cases hy with
      | inl hfalse => rw [hsrc] at hfalse; exact Bool.noConfusion hfalse
      | inr heq => exact hne heq
  · intro ⟨hin, hout⟩
    refine ⟨fun y hy => ?_, fun y hy => hout y ?_⟩
    · obtain ⟨hsrc, hne⟩ := (Attempt.mem_earlierPools_iff hlast y).mp hy
      rw [length_eligibleByValue_of_mem_attempts hagree ha hsrc]
      exact hin y hsrc hne
    · cases hsrc : a.sources y with
      | false => exact Or.inl rfl
      | true =>
        refine Or.inr (Decidable.byContradiction fun hne => hy ?_)
        exact (Attempt.mem_earlierPools_iff hlast y).mpr ⟨hsrc, hne⟩

/-- The choices of earlier counts come from the greatest down: of two choices, the one that comes
first has the greater count at the first earlier value pool at which they differ. -/
theorem pairwise_earlierChoices (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    (sc.earlierChoices lists a).Pairwise (NoteCounts.GreaterFirst a.earlierPools) :=
  NoteCounts.pairwise_choicesFrom _ a.nodup_earlierPools

/-- The choices of earlier counts hold no choice twice. -/
theorem nodup_earlierChoices (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    (sc.earlierChoices lists a).Nodup :=
  NoteCounts.nodup_choicesFrom _ a.nodup_earlierPools

/-! ## The test that leaves out a choice -/

/-- The test that leaves out a choice of earlier counts. The argument `sc` is the fixed context, `a`
is the attempt, `n` is the choice of earlier counts, and `x` is the last value pool. The proposition
is that every change mode that the change strategy lists for `a` breaks the limits with the earlier
counts of `n`, one note of `x` and the transparent outputs that every candidate of `a` spends:
`sc.BreaksAllAt a (InputClass.ofParts (Fun.update n x 1) (SpendableOutput.countIn a.outputs))`. In
each transparent input class, the spend count is the number of the transparent outputs that every
candidate of `a` spends in the class. -/
def ChoiceLeftOut (sc : SearchContext) (a : Attempt) (n : NoteCounts) (x : Pool) : Prop :=
  sc.BreaksAllAt a (InputClass.ofParts (Fun.update n x 1) (SpendableOutput.countIn a.outputs))

/-- `ChoiceLeftOut` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (n : NoteCounts) (x : Pool) :
    Decidable (sc.ChoiceLeftOut a n x) :=
  inferInstanceAs (Decidable (sc.BreaksAllAt a
    (InputClass.ofParts (Fun.update n x 1) (SpendableOutput.countIn a.outputs))))

/-- The choices of earlier counts that the wallet does not leave out. The argument `sc` is the fixed
context, `lists` is the note lists of the search, `a` is the attempt, and `x` is its last value
pool. The result is the list `sc.earlierChoices lists a` without the choices `n` with
`sc.ChoiceLeftOut a n x`, in the same order. -/
def keptChoices (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) :
    List NoteCounts :=
  (sc.earlierChoices lists a).filter fun n => !decide (sc.ChoiceLeftOut a n x)

/-- Note counts are a kept choice exactly when it is a choice of earlier counts and the wallet
does not leave it out. -/
theorem mem_keptChoices_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool)
    (n : NoteCounts) :
    n ∈ sc.keptChoices lists a x ↔ n ∈ sc.earlierChoices lists a ∧ ¬ sc.ChoiceLeftOut a n x := by
  rw [keptChoices, List.mem_filter, Bool.not_eq_true', decide_eq_false_iff_not]

/-- The test that leaves out a choice is safe.

Hypotheses: the size estimate of the layout context does not fall as the numbers of a layout grow
(`LayoutContext.EstimateMonotone`); the wallet leaves out the choice `n` for the last value pool
`x`; the spend counts `counts` have the count of `n` in the notes of every value pool other than
`x`, at least 1 in the notes of `x`, and at least the number of the transparent outputs that every
candidate of `a` spends in each transparent input class; and the change strategy lists `m` for `a`.

Conclusion: the layout of `m` with `counts` is not within the limits. -/
theorem not_withinLimits_of_choiceLeftOut (hmono : sc.layout.EstimateMonotone) {n : NoteCounts}
    (h : sc.ChoiceLeftOut a n x) {counts : SpendCounts}
    (hcounts : ∀ y, y ≠ x → counts (.notes y) = n y) (hx : 1 ≤ counts (.notes x))
    (houtputs : ∀ t, SpendableOutput.countIn a.outputs t ≤ counts (.transparent t)) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary) :
    ¬ sc.limits.WithinLimits sc.layout (sc.layout.layout (sc.attemptContext a) m counts) := by
  refine Limits.not_withinLimits_of_counts_le hmono (h m hm)
    (InputClass.ofParts_le (fun y => ?_) houtputs)
  by_cases hy : y = x
  · rw [hy, Fun.update_self]
    exact hx
  · rw [Fun.update_of_ne hy, hcounts y hy]
    exact Nat.le_refl _

end SearchContext

end InputSelection
