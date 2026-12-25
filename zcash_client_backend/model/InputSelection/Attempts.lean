import InputSelection.SearchContext

/-!
# The attempts of a search, in their order

This module defines an attempt (`Attempt`), the conditions under which the wallet makes an
attempt (`SearchContext.AttemptOf`), and the list of the attempts of a search in the order in
which the wallet makes them (`SearchContext.attempts`), computed from the note lists of the
search and the fixed context alone.

For each group of lock classes of the policy (`LockedInputPolicy.attemptLocks`), in order, the
wallet takes the value pools with queries that have an eligible note in the lock classes of the
group. The wallet knows these value pools from the oldest-first lists: the count
`SearchLists.eligibleCount` is positive (`SearchContext.eligiblePools`). The group has first the
attempt in the value pool of the payments, when every payout of the request is a payment in one
value pool and that value pool is one of those value pools. It has then the attempts whose source
value pools are the first one, the first two, and so on, of those value pools in the pool order.
The wallet makes no attempt for which the change strategy lists no change mode, and makes every
other attempt of the group.

The module holds these theorems:

* an attempt is in the list exactly when it satisfies the conditions for the value pools that
  the wallet computes from the lists (`SearchContext.mem_attempts_iff`);
* the order: every attempt with the preferred lock class alone comes before every attempt with
  both lock classes (`SearchContext.attempts_pairwise_both`); within a group, the attempt in the
  value pool of the payments comes first (`SearchContext.attempts_pairwise_paymentPool`), and the
  other attempts come in the increasing order of the number of their source value pools
  (`SearchContext.attempts_pairwise_card`);
* the list has no two equal attempts (`SearchContext.attempts_nodup`);
* a candidate with the source value pools of an attempt and with the transparent outputs that every
  candidate of the attempt spends has the source summary of the attempt (`Attempt.sourceSummary`,
  `Attempt.sourceSummary_ofNotes`);
* the rule context of an attempt is the rule context of its kind
  (`SearchContext.attemptContext_eq`), and the list does not depend on the dust action
  (`SearchContext.attempts_withDustAction`).

The facts about each attempt of the list, and the value pools of each group from the view of the
wallet, are in the module `AttemptFacts`. No definition or theorem of this module names a
particular value pool.
-/

namespace InputSelection

/-! ## Attempts -/

/-- An attempt: one try of the wallet during input selection. The structure holds the source
value pools of the attempt (`sources`), its lock classes (`locks`), its kind (`kind`), and the
transparent outputs that every candidate of the attempt spends (`outputs`). The change mode is not
part of an attempt. Two attempts can have the same source value pools and lock classes and differ in
their kind. -/
@[ext]
structure Attempt where
  /-- The source value pools of the attempt. -/
  sources : PoolSet
  /-- The lock classes of the attempt. -/
  locks : AttemptLocks
  /-- The kind of the attempt. -/
  kind : AttemptKind
  /-- The transparent outputs that every candidate of the attempt spends. The default is the empty
  list: the candidates of the attempt spend no transparent output. -/
  outputs : List SpendableOutput := []

namespace Attempt

/-- Equality of attempts is decidable. Two attempts are equal exactly when they have the same source
value pools, the same lock classes, the same kind and the same transparent outputs. The instance is
the conjunction of the equalities of the four fields. A derived instance would cast along the proof
of `a.sources = b.sources`. For two sets of value pools that are equal only value pool by value
pool, that proof does not reduce, so `decide` could not evaluate the derived instance. -/
instance : DecidableEq Attempt := fun a b =>
  decidable_of_iff
    (a.sources = b.sources ∧ a.locks = b.locks ∧ a.kind = b.kind ∧ a.outputs = b.outputs)
    (Attempt.ext_iff).symm

/-- The attempt of a group in the value pool of the payments, before the test of its change
modes. The argument `po` is the payouts of the request, `pools` is the set of the value pools with
queries that have an eligible note in the lock classes of the group, and `L` is the lock classes
of the group. When every payout of the request is a payment in the value pool `x`
(`po.onePool? = some x`) and `pools x = true`, the result is the attempt with the only source
value pool `x`, the lock classes `L` and the kind `paymentPool`. Otherwise the result is
`none`. -/
def paymentPool? (po : Payouts) (pools : PoolSet) (L : AttemptLocks) : Option Attempt :=
  (po.onePool?.filter pools).map fun x =>
    { sources := PoolSet.single x, locks := L, kind := .paymentPool }

/-- The attempts of a group whose kind is `general`, before the test of their change modes. The
argument `pools` is the set of the value pools with queries that have an eligible note in the lock
classes of the group, and `L` is the lock classes of the group. For each `k` from 1 to the number
of value pools of `pools`, in increasing order, the result has the attempt with the source value
pools `pools.firstPools k`, the lock classes `L` and the kind `general`. -/
def generalAttempts (pools : PoolSet) (L : AttemptLocks) : List Attempt :=
  (List.range pools.card).map fun k =>
    { sources := pools.firstPools (k + 1), locks := L, kind := .general }

/-- An attempt is the attempt of a group in the value pool of the payments exactly when every
payout is a payment in a value pool `x` of `pools`, and the attempt has the only source value pool
`x`, the lock classes `L` and the kind `paymentPool`. -/
theorem mem_toList_paymentPool?_iff (po : Payouts) (pools : PoolSet) (L : AttemptLocks)
    (a : Attempt) :
    a ∈ (paymentPool? po pools L).toList ↔
      ∃ x, po.InOnePool x ∧ pools x = true ∧
        a = { sources := PoolSet.single x, locks := L, kind := .paymentPool } := by
  rw [Option.mem_toList, paymentPool?, Option.map_eq_some_iff]
  constructor
  · intro ⟨x, hx, ha⟩
    obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp hx
    exact ⟨x, (po.onePool?_eq_some_iff x).mp h1, h2, ha.symm⟩
  · intro ⟨x, h1, h2, ha⟩
    exact ⟨x, Option.filter_eq_some_iff.mpr ⟨(po.onePool?_eq_some_iff x).mpr h1, h2⟩, ha.symm⟩

/-- An attempt is an attempt of a group with the kind `general` exactly when it has the source
value pools `pools.firstPools k` for some `k` from 1 to the number of value pools of `pools`, the
lock classes `L` and the kind `general`. -/
theorem mem_generalAttempts_iff (pools : PoolSet) (L : AttemptLocks) (a : Attempt) :
    a ∈ generalAttempts pools L ↔
      ∃ k, 1 ≤ k ∧ k ≤ pools.card ∧
        a = { sources := pools.firstPools k, locks := L, kind := .general } := by
  rw [generalAttempts, List.mem_map]
  constructor
  · intro ⟨j, hj, ha⟩
    have hjlt := List.mem_range.mp hj
    exact ⟨j + 1, by omega, by omega, ha.symm⟩
  · intro ⟨k, hk1, hk2, ha⟩
    refine ⟨k - 1, List.mem_range.mpr (by omega), ?_⟩
    rw [ha, Nat.sub_add_cancel hk1]

/-- The attempt of a group in the value pool of the payments has the kind `paymentPool`. -/
theorem kind_of_mem_toList_paymentPool? {po : Payouts} {pools : PoolSet}
    {L : AttemptLocks} {a : Attempt} (h : a ∈ (paymentPool? po pools L).toList) :
    a.kind = .paymentPool := by
  obtain ⟨_, _, _, rfl⟩ := (mem_toList_paymentPool?_iff po pools L a).mp h
  rfl

/-- An attempt of `generalAttempts pools L` has the kind `general`. -/
theorem kind_of_mem_generalAttempts {pools : PoolSet} {L : AttemptLocks} {a : Attempt}
    (h : a ∈ generalAttempts pools L) : a.kind = .general := by
  obtain ⟨_, _, _, rfl⟩ := (mem_generalAttempts_iff pools L a).mp h
  rfl

/-- The attempts of `generalAttempts pools L` come in the increasing order of the number of
their source value pools. -/
theorem pairwise_card_generalAttempts (pools : PoolSet) (L : AttemptLocks) :
    (generalAttempts pools L).Pairwise (fun a b => a.sources.card < b.sources.card) := by
  rw [generalAttempts, List.pairwise_map]
  refine List.Pairwise.imp_of_mem ?_ List.pairwise_lt_range
  intro i j hi hj hij
  have hilt := List.mem_range.mp hi
  have hjlt := List.mem_range.mp hj
  show (pools.firstPools (i + 1)).card < (pools.firstPools (j + 1)).card
  rw [PoolSet.card_firstPools, PoolSet.card_firstPools]
  omega

/-- The source summary of the candidates of an attempt. The argument `a` is the attempt. The result
has the source value pools of `a`. Its field `coinbase` is `true` exactly when some output of
`a.outputs` has a class of coinbase outputs, and its field `postQuantum` is `true` exactly when some
output of `a.outputs` has a post-quantum class. The change strategy lists the change modes of an
attempt from its kind and this summary. -/
def sourceSummary (a : Attempt) : SourceSummary :=
  { pools := a.sources
    coinbase := a.outputs.any fun o => (InputClass.transparent o.cls).isCoinbase
    postQuantum := a.outputs.any fun o => (InputClass.transparent o.cls).isPostQuantum }

/-- The source summary of an attempt without a transparent output is that of the notes of its source
value pools: if `a.outputs = []`, then `a.sourceSummary = .ofPools a.sources`. -/
theorem sourceSummary_of_outputs_eq_nil {a : Attempt} (h : a.outputs = []) :
    a.sourceSummary = .ofPools a.sources := by
  unfold sourceSummary
  rw [h]
  rfl

/-- A candidate with the source value pools of an attempt and with the transparent outputs that
every candidate of the attempt spends has the source summary of the attempt. Let the candidate of
the lists of notes `notes` and the outputs `a.outputs` have the source value pools of `a`. Then its
source summary is `a.sourceSummary`. -/
theorem sourceSummary_ofNotes {a : Attempt} {notes : Pool → List Note}
    (h : (Candidate.ofNotes notes a.outputs).sources = a.sources) :
    (Candidate.ofNotes notes a.outputs).sourceSummary = a.sourceSummary := by
  have hbit : ∀ p : TransparentClass → Bool,
      decide (∃ k, 0 < (Candidate.ofNotes notes a.outputs).counts k ∧
        k.transparent?.any p = true) = a.outputs.any fun o => p o.cls := by
    intro p
    rw [Bool.eq_iff_iff, decide_eq_true_iff, InputClass.exists_any_transparent?_iff,
      List.any_eq_true]
    constructor
    · intro ⟨t, ht, hp⟩
      obtain ⟨o, ho, rfl⟩ := (SpendableOutput.countIn_pos_iff a.outputs t).mp ht
      exact ⟨o, ho, hp⟩
    · intro ⟨o, ho, hp⟩
      exact ⟨o.cls, (SpendableOutput.countIn_pos_iff a.outputs o.cls).mpr ⟨o, ho, rfl⟩, hp⟩
  show SourceSummary.mk _ _ _ = SourceSummary.mk _ _ _
  rw [SourceSummary.mk.injEq]
  exact ⟨h, hbit _, hbit _⟩

/-- The candidates of an attempt without a note. The argument `a` is the attempt. When every
candidate of `a` spends a transparent output (`a.outputs ≠ []`), the result holds the one list of
notes without a note in any value pool: its candidate holds the outputs `a.outputs` alone. When
`a.outputs = []`, the result is empty: the wallet evaluates no candidate without an input. -/
def candidatesWithoutNotes (a : Attempt) : List (Pool → List Note) :=
  if a.outputs = [] then [] else [fun _ => []]

/-- Notes are a candidate of `a` without a note exactly when `a.outputs ≠ []` and the notes are
empty in every value pool. -/
theorem mem_candidatesWithoutNotes_iff (a : Attempt) (notes : Pool → List Note) :
    notes ∈ a.candidatesWithoutNotes ↔ a.outputs ≠ [] ∧ notes = fun _ => [] := by
  unfold candidatesWithoutNotes
  by_cases h : a.outputs = []
  · rw [ite_eq_left h]
    exact ⟨fun hm => absurd hm List.not_mem_nil, fun hm => absurd h hm.1⟩
  · rw [ite_eq_right h, List.mem_singleton]
    exact ⟨fun hm => ⟨h, hm⟩, fun hm => hm.2⟩

end Attempt

/-! ## The conditions for an attempt and the list of the attempts -/

namespace SearchContext

/-- The context of rules V0 to V3 of an attempt. The argument `sc` is the fixed context, and `a`
is the attempt. The result is the rule context for the kind of `a`:
`sc.ruleContext a.kind`. -/
abbrev attemptContext (sc : SearchContext) (a : Attempt) : RuleContext :=
  sc.ruleContext a.kind

/-- The rule context of an attempt is the rule context of its kind. -/
theorem attemptContext_eq (sc : SearchContext) (a : Attempt) :
    sc.attemptContext a = sc.ruleContext a.kind :=
  rfl

/-- The change strategy lists a change mode for an attempt. The argument `sc` is the fixed
context, and `a` is the attempt. The result is `true` when the list
`sc.listedModes a.kind a.sourceSummary` is not empty. -/
def hasChangeMode (sc : SearchContext) (a : Attempt) : Bool :=
  !(sc.listedModes a.kind a.sourceSummary).isEmpty

/-- `sc.hasChangeMode a` is `true` exactly when the change strategy lists a change mode for the kind
and the source summary of `a`. -/
theorem hasChangeMode_eq_true_iff (sc : SearchContext) (a : Attempt) :
    sc.hasChangeMode a = true ↔ sc.listedModes a.kind a.sourceSummary ≠ [] := by
  rw [hasChangeMode, Bool.not_eq_true', List.isEmpty_eq_false_iff]

/-- The attempts of one group, in the order in which the wallet makes them. The argument `sc` is
the fixed context, `pools` is the set of the value pools with queries that have an eligible note
in the lock classes of the group, and `L` is the lock classes of the group. The result is the
attempt in the value pool of the payments (`Attempt.paymentPool?`), followed by the attempts with
the kind `general` (`Attempt.generalAttempts`), without the attempts for which the change strategy
lists no change mode. -/
def group (sc : SearchContext) (pools : PoolSet) (L : AttemptLocks) : List Attempt :=
  ((Attempt.paymentPool? sc.payouts pools L).toList ++ Attempt.generalAttempts pools L).filter
    sc.hasChangeMode

/-- The attempts of a search for given value pools of each group. The argument `sc` is the fixed
context. For the lock classes `L` of a group, `pools L` is the set of the value pools with queries
that have an eligible note in `L`. The result is the attempts of each group of
`sc.policy.attemptLocks`, group after group in that order (`SearchContext.group`). -/
def attemptsFrom (sc : SearchContext) (pools : AttemptLocks → PoolSet) : List Attempt :=
  sc.policy.attemptLocks.flatMap fun L => sc.group (pools L) L

/-- The value pools with queries that have an eligible note in the lock classes `L`, from the note
lists of a search. The argument `sc` is the fixed context, `lists` is the note lists, and `L` is
the lock classes. The value pool `x` is in the result when `x` has queries and the count
`lists.eligibleCount L x` is positive. -/
def eligiblePools (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) : PoolSet :=
  fun x => sc.queried x && decide (0 < lists.eligibleCount L x)

/-- The attempts of a search, in the order in which the wallet makes them. The argument `sc` is
the fixed context, and `lists` is the note lists of the search. The result is
`sc.attemptsFrom (sc.eligiblePools lists)`. The wallet computes it from the lists and the fixed
context alone. -/
def attempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.attemptsFrom (sc.eligiblePools lists)

/-- The conditions under which the wallet makes an attempt. The argument `sc` is the fixed
context. For the lock classes `L` of a group, `pools L` is the set of the value pools with queries
that have an eligible note in `L`. An attempt satisfies the conditions in two cases.

* The attempt in the value pool `x` of the payments: the lock classes `L` are those of a group of
  the policy, every payout of the request is a payment in `x`, `x` is in `pools L`, the change
  strategy lists a change mode for the kind `paymentPool` and the only source value pool `x`, and
  the attempt has the source value pools `PoolSet.single x`.
* An attempt with the kind `general`: the lock classes `L` are those of a group of the policy,
  `k` is a number from 1 to the number of value pools of `pools L`, the change strategy lists a
  change mode for the kind `general` and the first `k` value pools of `pools L`, and the attempt
  has those `k` value pools as its source value pools. -/
inductive AttemptOf (sc : SearchContext) (pools : AttemptLocks → PoolSet) : Attempt → Prop where
  /-- The attempt in the value pool `x` of the payments. -/
  | paymentPool {x : Pool} {L : AttemptLocks} (hL : L ∈ sc.policy.attemptLocks)
      (hpay : sc.payouts.InOnePool x) (hx : pools L x = true)
      (hlisted : sc.changeModes .paymentPool (PoolSet.single x) ≠ []) :
      AttemptOf sc pools { sources := PoolSet.single x, locks := L, kind := .paymentPool }
  /-- The attempt with the kind `general` and the first `k` value pools of `pools L` as its
  source value pools. -/
  | general {k : Nat} {L : AttemptLocks} (hL : L ∈ sc.policy.attemptLocks) (hk : 1 ≤ k)
      (hle : k ≤ (pools L).card)
      (hlisted : sc.changeModes .general ((pools L).firstPools k) ≠ []) :
      AttemptOf sc pools { sources := (pools L).firstPools k, locks := L, kind := .general }

/-! ## Membership -/

/-- Every attempt of `sc.group pools L` has the lock classes `L`. -/
theorem locks_of_mem_group {sc : SearchContext} {pools : PoolSet} {L : AttemptLocks}
    {a : Attempt} (h : a ∈ sc.group pools L) : a.locks = L := by
  rw [group, List.mem_filter, List.mem_append] at h
  obtain ⟨hmem, _⟩ := h
  cases hmem with
  | inl hpp =>
    obtain ⟨_, _, _, rfl⟩ := (Attempt.mem_toList_paymentPool?_iff _ pools L a).mp hpp
    rfl
  | inr hg =>
    obtain ⟨_, _, _, rfl⟩ := (Attempt.mem_generalAttempts_iff pools L a).mp hg
    rfl

/-- An attempt is in `sc.attemptsFrom pools` exactly when it satisfies the conditions
`sc.AttemptOf pools`. -/
theorem mem_attemptsFrom_iff (sc : SearchContext) (pools : AttemptLocks → PoolSet)
    (a : Attempt) : a ∈ sc.attemptsFrom pools ↔ sc.AttemptOf pools a := by
  rw [attemptsFrom, List.mem_flatMap]
  constructor
  · intro ⟨L, hL, ha⟩
    rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff] at ha
    obtain ⟨hmem, hlisted⟩ := ha
    cases hmem with
    | inl hpp =>
      obtain ⟨x, hpay, hx, rfl⟩ :=
        (Attempt.mem_toList_paymentPool?_iff sc.payouts (pools L) L a).mp hpp
      exact .paymentPool hL hpay hx hlisted
    | inr hg =>
      obtain ⟨k, hk1, hk2, rfl⟩ := (Attempt.mem_generalAttempts_iff (pools L) L a).mp hg
      exact .general hL hk1 hk2 hlisted
  · intro h
    cases h with
    | @paymentPool x L hL hpay hx hlisted =>
      refine ⟨L, hL, ?_⟩
      rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff]
      exact ⟨Or.inl ((Attempt.mem_toList_paymentPool?_iff _ _ _ _).mpr ⟨x, hpay, hx, rfl⟩),
        hlisted⟩
    | @general k L hL hk1 hk2 hlisted =>
      refine ⟨L, hL, ?_⟩
      rw [group, List.mem_filter, List.mem_append, hasChangeMode_eq_true_iff]
      exact ⟨Or.inr ((Attempt.mem_generalAttempts_iff _ _ _).mpr ⟨k, hk1, hk2, rfl⟩), hlisted⟩

/-- An attempt is in the list of the attempts of a search exactly when it satisfies the
conditions for the value pools that the wallet computes from the lists:
`sc.AttemptOf (sc.eligiblePools lists)`. -/
theorem mem_attempts_iff (sc : SearchContext) (lists : SearchLists) (a : Attempt) :
    a ∈ sc.attempts lists ↔ sc.AttemptOf (sc.eligiblePools lists) a :=
  sc.mem_attemptsFrom_iff _ a

/-! ## The order of the attempts -/

/-- A relation holds for each two attempts of `sc.attemptsFrom pools`, the earlier first, under
two conditions. The relation holds for each two attempts of one group, the earlier first. For
each two groups of the policy, the earlier first, the relation holds for every attempt with the
lock classes of the earlier group and every attempt with the lock classes of the later group. -/
theorem attemptsFrom_pairwise {sc : SearchContext} {pools : AttemptLocks → PoolSet}
    {R : Attempt → Attempt → Prop} (hgroup : ∀ L, (sc.group (pools L) L).Pairwise R)
    (hlocks : sc.policy.attemptLocks.Pairwise
      (fun L L' => ∀ a b, a.locks = L → b.locks = L' → R a b)) :
    (sc.attemptsFrom pools).Pairwise R := by
  rw [attemptsFrom, List.pairwise_flatMap]
  refine ⟨fun L _ => hgroup L, hlocks.imp fun h a ha b hb => ?_⟩
  exact h a b (locks_of_mem_group ha) (locks_of_mem_group hb)

/-- A relation holds for each two attempts of one group, the earlier first, under two conditions.
The relation holds for each two attempts of `Attempt.generalAttempts pools L`, the earlier first.
The relation holds for the attempt in the value pool of the payments and every attempt of
`Attempt.generalAttempts pools L`. -/
theorem group_pairwise {sc : SearchContext} {pools : PoolSet} {L : AttemptLocks}
    {R : Attempt → Attempt → Prop} (hg : (Attempt.generalAttempts pools L).Pairwise R)
    (hpp : ∀ a ∈ (Attempt.paymentPool? sc.payouts pools L).toList,
      ∀ b ∈ Attempt.generalAttempts pools L, R a b) :
    (sc.group pools L).Pairwise R := by
  have hone : (Attempt.paymentPool? sc.payouts pools L).toList.Pairwise R := by
    cases Attempt.paymentPool? sc.payouts pools L with
    | none => exact List.Pairwise.nil
    | some a => exact List.pairwise_singleton R a
  exact List.Pairwise.filter _ (List.pairwise_append.mpr ⟨hone, hg, hpp⟩)

/-- For each two attempts of `sc.attemptsFrom pools`, if the earlier has both lock classes, the
later has both lock classes. -/
theorem attemptsFrom_pairwise_both (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) := by
  refine attemptsFrom_pairwise (fun L => List.pairwise_of_forall_mem_list ?_) ?_
  · intro a ha b hb h
    rw [locks_of_mem_group hb, ← locks_of_mem_group ha]
    exact h
  · refine sc.policy.pairwise_both_attemptLocks.imp fun hLL' a b ha hb h => ?_
    rw [hb]
    rw [ha] at h
    exact hLL' h

/-- For each two attempts of `sc.attemptsFrom pools` with the same lock classes, the later has the
kind `general`: in each group, the attempt in the value pool of the payments comes first. -/
theorem attemptsFrom_pairwise_paymentPool (sc : SearchContext)
    (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) := by
  refine attemptsFrom_pairwise (fun L => group_pairwise ?_ ?_) ?_
  · exact List.pairwise_of_forall_mem_list fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · exact fun _ _ _ hb _ => Attempt.kind_of_mem_generalAttempts hb
  · refine sc.policy.nodup_attemptLocks.imp fun hne a b ha hb heq => ?_
    rw [ha, hb] at heq
    exact absurd heq hne

/-- For each two attempts of `sc.attemptsFrom pools` with the same lock classes, if the earlier
has the kind `general`, it has fewer source value pools than the later. -/
theorem attemptsFrom_pairwise_card (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Pairwise
      (fun a b => a.locks = b.locks → a.kind = .general → a.sources.card < b.sources.card) := by
  refine attemptsFrom_pairwise (fun L => group_pairwise ?_ ?_) ?_
  · exact (Attempt.pairwise_card_generalAttempts (pools L) L).imp fun h _ _ => h
  · intro a ha _ _ _ hgeneral
    rw [Attempt.kind_of_mem_toList_paymentPool? ha] at hgeneral
    nomatch hgeneral
  · refine sc.policy.nodup_attemptLocks.imp fun hne a b ha hb heq => ?_
    rw [ha, hb] at heq
    exact absurd heq hne

/-- The list `sc.attemptsFrom pools` has no two equal attempts. -/
theorem attemptsFrom_nodup (sc : SearchContext) (pools : AttemptLocks → PoolSet) :
    (sc.attemptsFrom pools).Nodup :=
  ((sc.attemptsFrom_pairwise_paymentPool pools).and (sc.attemptsFrom_pairwise_card pools)).imp
    fun ⟨hfirst, hcard⟩ heq => by
      subst heq
      exact Nat.lt_irrefl _ (hcard rfl (hfirst rfl))

/-- Every attempt with the preferred lock class alone comes before every attempt with both lock
classes: for each two attempts of the list, if the earlier has both lock classes, the later has
both lock classes. -/
theorem attempts_pairwise_both (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks.both = true → b.locks.both = true) :=
  sc.attemptsFrom_pairwise_both _

/-- Within a group, the attempt in the value pool of the payments comes first: for each two
attempts of the list with the same lock classes, the later has the kind `general`. -/
theorem attempts_pairwise_paymentPool (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise (fun a b => a.locks = b.locks → b.kind = .general) :=
  sc.attemptsFrom_pairwise_paymentPool _

/-- Within a group, the attempts with the kind `general` come in the increasing order of the
number of their source value pools: for each two attempts of the list with the same lock classes,
if the earlier has the kind `general`, it has fewer source value pools than the later. -/
theorem attempts_pairwise_card (sc : SearchContext) (lists : SearchLists) :
    (sc.attempts lists).Pairwise
      (fun a b => a.locks = b.locks → a.kind = .general → a.sources.card < b.sources.card) :=
  sc.attemptsFrom_pairwise_card _

/-- The list of the attempts of a search has no two equal attempts. -/
theorem attempts_nodup (sc : SearchContext) (lists : SearchLists) : (sc.attempts lists).Nodup :=
  sc.attemptsFrom_nodup _


/-- The attempts do not depend on the dust action: the list of the attempts for
`sc.withDustAction action` is the list for `sc`, for the same note lists. -/
theorem attempts_withDustAction (sc : SearchContext) (action : DustAction)
    (lists : SearchLists) : (sc.withDustAction action).attempts lists = sc.attempts lists :=
  rfl
end SearchContext

end InputSelection
