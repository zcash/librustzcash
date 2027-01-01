import InputSelection.Rounds

/-!
# The further attempts of a group of lock classes

This module defines the further attempts of a group (`SearchContext.furtherAttempts`). A further
attempt spends the notes of one value pool in the first stage of closure and no other input. In a
transaction with another source class, rule V2 bounds the value of the other inputs when the change
goes to that value pool. Without another source class there is no such bound. So the notes of that
value pool alone can pay where a transaction with more inputs cannot.

The wallet makes one further attempt for each value pool that satisfies four conditions
(`SearchContext.FurtherPool`), in the pool order. The further attempts come after the ordinary
attempts of the group (`SearchContext.ordinaryAttempts`). A further attempt is no proposal with
further inputs: the further inputs of a proposal (module `FurtherInputs`) are inputs that the wallet
adds to a result.

The module holds these theorems:

* the members of the list (`SearchContext.mem_furtherAttempts_iff`), with the lock classes of the
  group, the kind `general`, no transparent output (`SearchContext.of_mem_furtherAttempts`), and a
  listed change mode (`SearchContext.listedModes_ne_nil_of_mem_furtherAttempts`);
* no further attempt of a group is an ordinary attempt of that group
  (`SearchContext.not_mem_ordinaryAttempts_of_mem_furtherAttempts`), and the list has no two equal
  attempts (`SearchContext.furtherAttempts_nodup`);
* without a value pool in the first stage of closure, a group has no further attempt
  (`SearchContext.furtherAttempts_eq_nil`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

/-- The attempt with the notes of one value pool as its only source class. The argument `L` is the
lock classes, and `x` is the value pool. The result has the only source value pool `x`, the lock
classes `L`, the kind `general` and no transparent output. -/
def Attempt.further (L : AttemptLocks) (x : Pool) : Attempt :=
  { sources := PoolSet.single x, locks := L, kind := .general }

namespace SearchContext

/-! ## The value pools of the further attempts -/

/-- The conditions under which the wallet makes a further attempt with the notes of a value pool.
The argument `sc` is the fixed context, `lists` is the lists of the search, `L` is the lock classes
of the group, and `x` is the value pool. The structure holds four conditions. -/
structure FurtherPool (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) (x : Pool) :
    Prop where
  /-- The value pool `x` is in the first stage of closure. -/
  firstStage : sc.closures x = .firstStage
  /-- The value pool `x` has queries and an eligible note in `L`, by the lists. -/
  eligible : sc.eligiblePools lists L x = true
  /-- For the notes of `x` as the only source class, the change strategy lists a change mode whose
  change goes to `x`. -/
  changeListed : ∃ m ∈ sc.listedModes .general (.ofPools (PoolSet.single x)),
    changePool m.destination = some x
  /-- No ordinary attempt of the group has the notes of `x` as its only source class. -/
  notOrdinary : ∀ a ∈ sc.ordinaryAttempts lists L, ¬ (a.sources = PoolSet.single x ∧ a.outputs = [])

/-- `FurtherPool` holds exactly when its four conditions hold. -/
theorem furtherPool_iff (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) (x : Pool) :
    sc.FurtherPool lists L x ↔
      (sc.closures x = .firstStage ∧ sc.eligiblePools lists L x = true ∧
        (∃ m ∈ sc.listedModes .general (.ofPools (PoolSet.single x)),
          changePool m.destination = some x) ∧
        ∀ a ∈ sc.ordinaryAttempts lists L, ¬ (a.sources = PoolSet.single x ∧ a.outputs = [])) :=
  ⟨fun h => ⟨h.firstStage, h.eligible, h.changeListed, h.notOrdinary⟩,
    fun ⟨h1, h2, h3, h4⟩ => ⟨h1, h2, h3, h4⟩⟩

/-- `FurtherPool` is decidable. -/
instance (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) (x : Pool) :
    Decidable (sc.FurtherPool lists L x) :=
  decidable_of_iff _ (sc.furtherPool_iff lists L x).symm

/-! ## The further attempts -/

/-- The further attempts of a group of lock classes, in their order. The argument `sc` is the fixed
context, `lists` is the lists of the search, and `L` is the lock classes of the group. The result
has the attempt `Attempt.further L x` for each value pool `x` that satisfies
`SearchContext.FurtherPool`, in the pool order. -/
def furtherAttempts (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) : List Attempt :=
  (Pool.all.filter fun x => decide (sc.FurtherPool lists L x)).map (Attempt.further L)

/-- An attempt is a further attempt of a group exactly when it is the attempt `Attempt.further L x`
for a value pool `x` that satisfies the conditions. -/
theorem mem_furtherAttempts_iff (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (a : Attempt) :
    a ∈ sc.furtherAttempts lists L ↔ ∃ x, sc.FurtherPool lists L x ∧ a = Attempt.further L x := by
  rw [furtherAttempts, List.mem_map]
  constructor
  · intro ⟨x, hx, ha⟩
    exact ⟨x, of_decide_eq_true (List.mem_filter.mp hx).2, ha.symm⟩
  · intro ⟨x, hx, ha⟩
    exact ⟨x, List.mem_filter.mpr ⟨Pool.mem_all x, decide_eq_true hx⟩, ha.symm⟩

variable {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks} {a : Attempt}

/-- A further attempt of a group has the lock classes of the group, the kind `general` and no
transparent output. -/
theorem of_mem_furtherAttempts (h : a ∈ sc.furtherAttempts lists L) :
    a.locks = L ∧ a.kind = .general ∧ a.outputs = [] := by
  obtain ⟨_, _, rfl⟩ := (sc.mem_furtherAttempts_iff lists L a).mp h
  exact ⟨rfl, rfl, rfl⟩

/-- The change strategy lists a change mode for each further attempt. -/
theorem listedModes_ne_nil_of_mem_furtherAttempts (h : a ∈ sc.furtherAttempts lists L) :
    sc.listedModes a.kind a.sourceSummary ≠ [] := by
  obtain ⟨_, hx, rfl⟩ := (sc.mem_furtherAttempts_iff lists L a).mp h
  obtain ⟨_, hm, _⟩ := hx.changeListed
  exact List.ne_nil_of_mem hm

/-- No further attempt of a group is an ordinary attempt of that group. -/
theorem not_mem_ordinaryAttempts_of_mem_furtherAttempts (h : a ∈ sc.furtherAttempts lists L) :
    a ∉ sc.ordinaryAttempts lists L := by
  obtain ⟨_, hx, rfl⟩ := (sc.mem_furtherAttempts_iff lists L a).mp h
  exact fun hord => hx.notOrdinary _ hord ⟨rfl, rfl⟩

/-- The list of the further attempts of a group has no two equal attempts. -/
theorem furtherAttempts_nodup (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    (sc.furtherAttempts lists L).Nodup := by
  refine List.pairwise_map.mpr ((Pool.all_nodup.filter _).imp fun hne heq => hne ?_)
  have hsources := congrFun (congrArg Attempt.sources heq)
  exact ((PoolSet.single_eq_true_iff _ _).mp ((hsources _).symm.trans (PoolSet.single_self _)))

/-- Without a value pool in the first stage of closure, a group has no further attempt. -/
theorem furtherAttempts_eq_nil (h : ∀ x, sc.closures x ≠ .firstStage) (lists : SearchLists)
    (L : AttemptLocks) : sc.furtherAttempts lists L = [] :=
  List.eq_nil_iff_forall_not_mem.mpr fun _ ha =>
    have ⟨x, hx, _⟩ := (sc.mem_furtherAttempts_iff lists L _).mp ha
    h x hx.firstStage

end SearchContext

end InputSelection
