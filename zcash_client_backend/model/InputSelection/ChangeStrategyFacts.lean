import InputSelection.ChangeStrategy

/-!
# The facts about the list of change modes of a change strategy

This module holds the facts about the list of change modes of a change strategy of the wallet
(`ChangeStrategy.modes`), and the guarantees of the fixed context of a search with the lists of a
change strategy (`SearchContext.withStrategy`). The facts hold for every change strategy, with
and without a change memo, for every closure states, every set of value pools in which the account
can receive change, and all payouts.

* The form of the list: change modes with one change output, after a change mode without a change
  output or alone. The change outputs are the shielded change outputs, or the one transparent change
  output (`ChangeStrategy.exists_modes_eq_baseListOf`). Each occurs once, and the transparent change
  output is the only change output of its list (`ChangeStrategy.exists_modes_eq_baseListOf_nodup`).
  The list has no split, and its successors follow (`ChangeStrategy.baseList_modes`).
* The shielded change goes to a value pool in which the account can receive change, and to a value
  pool that is open or a source value pool (`ChangeStrategy.canReceive_of_mem_modes`,
  `ChangeStrategy.open_or_source_of_mem_modes`). Without a source value pool and with at most one
  open value pool, all shielded change of the list goes to one value pool
  (`ChangeStrategy.changePool_eq_of_mem_modes`).
* With a source value pool, and with a change memo, every change mode of the list has a change
  output (`ChangeStrategy.hasChangeOutput_of_source`, `ChangeStrategy.hasChangeOutput_of_hasMemo`).
  With a change memo, and with a source class with coinbase outputs, no change mode of the list has
  a transparent change output (`ChangeStrategy.transparentOutputSizes_of_mem_modes`). With a source
  class with post-quantum outputs, every transparent change output of the list is a post-quantum
  change output (`ChangeStrategy.isPostQuantum_of_mem_modes`).
* The fixed context with the lists of a change strategy has the guarantees when the closure states,
  the usable value pools, the payouts and the value pools in which the account can receive change
  satisfy the four facts that are not about a list (`SearchContext.guarantees_withStrategy`).

No definition or theorem of this module names a particular value pool or a kind of transparent
output.
-/

namespace InputSelection

namespace ChangeStrategy

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet} {po : Payouts}
  {k : AttemptKind} {hasMemo : Bool} {src : SourceSummary}

/-! ## The value pools of the shielded change -/

/-- The value pools of `generalPools`. If `x` is an element of
`generalPools closures canReceive U`, then `canReceive x = true`, and `x` is open or a source value
pool: `closures x = .notClosed` or `U x = true`. -/
theorem of_mem_generalPools {U : PoolSet} {x : Pool}
    (h : x ∈ generalPools closures canReceive U) :
    canReceive x = true ∧ (closures x = .notClosed ∨ U x = true) := by
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen, PoolClosures.mem_poolsIn_iff, Bool.and_eq_true] at h
    exact ⟨h.1.2, Or.inr h.1.1⟩
  · rw [generalPools_of_open hopen, PoolClosures.mem_poolsIn_iff] at h
    exact ⟨h.1, Or.inl h.2⟩

/-- The list `generalPools closures canReceive U` has each value pool at most once. -/
theorem nodup_generalPools (closures : PoolClosures) (canReceive U : PoolSet) :
    (generalPools closures canReceive U).Nodup := by
  have hin : ∀ state V, (closures.poolsIn state V).Nodup := fun _ V =>
    List.pairwise_reverse.mpr ((V.nodup_members.filter _).imp fun h => h.symm)
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen]
    exact hin _ _
  · rw [generalPools_of_open hopen]
    exact hin _ _

/-- The forms of `changePools`: the source value pools in which the account can receive change, or
the value pools of `generalPools`, or the same value pools with the fallback value pool first. -/
theorem changePools_cases (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (U : PoolSet) :
    s.changePools closures canReceive k U = U.members.filter canReceive ∨
      s.changePools closures canReceive k U = generalPools closures canReceive U ∨
      (s.fallbackPool ∈ generalPools closures canReceive U ∧
        s.changePools closures canReceive k U =
          s.fallbackPool :: (generalPools closures canReceive U).erase s.fallbackPool) := by
  unfold changePools
  split
  · split
    · exact Or.inl rfl
    · exact Or.inr (Or.inl rfl)
  · split
    next h => exact Or.inr (Or.inr ⟨h, rfl⟩)
    next => exact Or.inr (Or.inl rfl)

/-- The value pools of `changePools`. If `x` is an element of
`s.changePools closures canReceive k U`, then `canReceive x = true`, and `x` is open or a source
value pool: `closures x = .notClosed` or `U x = true`. -/
theorem of_mem_changePools {U : PoolSet} {x : Pool}
    (h : x ∈ s.changePools closures canReceive k U) :
    canReceive x = true ∧ (closures x = .notClosed ∨ U x = true) := by
  rcases s.changePools_cases closures canReceive k U with he | he | ⟨hf, he⟩ <;> rw [he] at h
  · obtain ⟨hU, hrecv⟩ := List.mem_filter.mp h
    exact ⟨hrecv, Or.inr ((U.mem_members_iff x).mp hU)⟩
  · exact of_mem_generalPools h
  · rcases List.mem_cons.mp h with rfl | h
    · exact of_mem_generalPools hf
    · exact of_mem_generalPools (List.mem_of_mem_erase h)

/-- The list `s.changePools closures canReceive k U` has each value pool at most once. -/
theorem nodup_changePools (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (U : PoolSet) : (s.changePools closures canReceive k U).Nodup := by
  have hg := nodup_generalPools closures canReceive U
  rcases s.changePools_cases closures canReceive k U with he | he | ⟨_, he⟩ <;> rw [he]
  · exact U.nodup_members.filter _
  · exact hg
  · exact List.nodup_cons.mpr ⟨fun h => (hg.mem_erase_iff.mp h).1 rfl, hg.erase _⟩

/-! ## The form of the list -/

/-- The form of the list of change modes. The list is
`baseListOf startsWithoutChange outputs` for some `startsWithoutChange` and `outputs`, with two
facts:

* `outputs` is `shieldedChange`; or it is `transparentChange`, the caller gave no change memo, and
  no source class holds coinbase outputs;
* if `startsWithoutChange` is `true`, then the caller gave no change memo, and no value pool is a
  source value pool. -/
theorem exists_modes_eq_baseListOf (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (po : Payouts) (k : AttemptKind) (src : SourceSummary) :
    ∃ startsWithoutChange outputs,
      s.modes hasMemo closures canReceive po k src = baseListOf startsWithoutChange outputs ∧
      (outputs = s.shieldedChange closures canReceive k src ∨
        (outputs = s.transparentChange src ∧ hasMemo = false ∧ src.coinbase = false)) ∧
      (startsWithoutChange = true → hasMemo = false ∧ ∀ x, src.pools x = false) := by
  cases hcb : src.coinbase with
  | true =>
    refine ⟨_, _, modes_of_coinbase hcb, Or.inl rfl, fun h => ?_⟩
    rw [Bool.and_eq_true, Bool.not_eq_true', Bool.not_eq_true', decide_eq_false_iff_not] at h
    exact ⟨h.1, fun x => Bool.eq_false_iff.mpr fun hx => h.2 ⟨x, hx⟩⟩
  | false =>
    by_cases h : (∃ x, src.pools x = true) ∨ hasMemo = true
    · refine ⟨_, _, modes_of_source_or_memo hcb h, ?_, fun h => nomatch h⟩
      split
      next h => exact Or.inr ⟨rfl, h.2.2, rfl⟩
      next => exact Or.inl rfl
    · obtain ⟨hsrc, hmemo⟩ := not_or.mp h
      have hU : ∀ x, src.pools x = false := fun x =>
        Bool.eq_false_iff.mpr fun hx => hsrc ⟨x, hx⟩
      have hmemo := Bool.eq_false_iff.mpr hmemo
      rw [modes_of_no_source hcb hU hmemo]
      split
      · exact ⟨_, _, rfl, Or.inr ⟨rfl, hmemo, rfl⟩, fun _ => ⟨hmemo, hU⟩⟩
      · split
        · exact ⟨_, _, rfl, Or.inr ⟨rfl, hmemo, rfl⟩, fun _ => ⟨hmemo, hU⟩⟩
        · split
          · exact ⟨_, _, rfl, Or.inl rfl, fun _ => ⟨hmemo, hU⟩⟩
          · exact ⟨_, _, rfl, Or.inl rfl, fun h => nomatch h⟩

/-- Each change output of the list occurs once. The list of change modes is
`baseListOf startsWithoutChange outputs` for some `startsWithoutChange` and `outputs`, with two
facts: `outputs` has no element twice; and if a transparent change output is an element of
`outputs`, then it is the only element. So the list has at most one change mode without a change
output, each value pool at most once, and at most one transparent change output, which is never in
one list with shielded change. -/
theorem exists_modes_eq_baseListOf_nodup (s : ChangeStrategy) (hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (po : Payouts) (k : AttemptKind)
    (src : SourceSummary) :
    ∃ startsWithoutChange outputs,
      s.modes hasMemo closures canReceive po k src = baseListOf startsWithoutChange outputs ∧
      outputs.Nodup ∧ ∀ o, .transparent o ∈ outputs → outputs = [.transparent o] := by
  obtain ⟨b, outputs, h, hout, _⟩ :=
    s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  refine ⟨b, outputs, h, ?_⟩
  rcases hout with rfl | ⟨rfl, _⟩
  · refine ⟨List.Pairwise.map _ (fun _ _ hne heq => hne (Successor.shielded.inj heq))
      (s.nodup_changePools closures canReceive k src.pools), fun o ho => ?_⟩
    obtain ⟨_, _, heq⟩ := List.mem_map.mp ho
    nomatch heq
  · unfold transparentChange
    cases s.transparentChange? src with
    | none => exact ⟨List.nodup_nil, fun _ ho => absurd ho List.not_mem_nil⟩
    | some t =>
      refine ⟨List.pairwise_singleton _ _, fun o ho => ?_⟩
      rw [List.mem_singleton.mp ho]
      rfl

/-- The list of change modes is a list without splits, with its successors: `BaseList` holds for
`s.modes hasMemo closures canReceive po k src`. -/
theorem baseList_modes (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (po : Payouts) (k : AttemptKind) (src : SourceSummary) :
    BaseList (s.modes hasMemo closures canReceive po k src) := by
  obtain ⟨b, outputs, h, _⟩ := s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  rw [h]
  exact baseList_baseListOf b outputs

/-! ## The value pools of the shielded change of the list -/

/-- The shielded change of the list goes to the value pools of `changePools`. If the change of the
change mode `m` of the list goes to the value pool `x`, then `x` is an element of
`s.changePools closures canReceive k src.pools`. -/
theorem mem_changePools_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src)
    (hx : changePool m.destination = some x) :
    x ∈ s.changePools closures canReceive k src.pools := by
  obtain ⟨_, _, h, hout, _⟩ := s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  rw [h] at hm
  have hmem := shielded_mem_of_mem_baseListOf hm hx
  rcases hout with rfl | ⟨rfl, _⟩
  · obtain ⟨y, hy, heq⟩ := List.mem_map.mp hmem
    rw [← Successor.shielded.inj heq]
    exact hy
  · obtain ⟨_, _, heq⟩ := List.mem_map.mp hmem
    nomatch heq

/-- The shielded change of the list goes only to a value pool in which the account can receive
change: if the change of the change mode `m` of the list goes to the value pool `x`, then
`canReceive x = true`. -/
theorem canReceive_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src)
    (hx : changePool m.destination = some x) :
    canReceive x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).1

/-- The shielded change of the list goes only to an open value pool or to a source value pool: if
the change of the change mode `m` of the list goes to the value pool `x`, then
`closures x = .notClosed` or `src.pools x = true`. -/
theorem open_or_source_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src)
    (hx : changePool m.destination = some x) :
    closures x = .notClosed ∨ src.pools x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).2

/-- Without a source value pool and with at most one open value pool, all shielded change of the
list goes to one value pool. Let no value pool of `src` be a source value pool, and let any two open
value pools be equal. If the changes of the change modes `m` and `m'` of the list go to the value
pools `x` and `y`, then `x = y`. The list has each value pool at most once
(`exists_modes_eq_baseListOf_nodup`), so it then has at most one shielded change mode. -/
theorem changePool_eq_of_mem_modes (hU : ∀ x, src.pools x = false)
    (hopen : ∀ x y, closures x = .notClosed → closures y = .notClosed → x = y)
    {m m' : ChangeMode} {x y : Pool} (hm : m ∈ s.modes hasMemo closures canReceive po k src)
    (hm' : m' ∈ s.modes hasMemo closures canReceive po k src)
    (hx : changePool m.destination = some x)
    (hy : changePool m'.destination = some y) : x = y :=
  have hsrc : ∀ z, src.pools z ≠ true := fun z => Bool.eq_false_iff.mp (hU z)
  hopen x y ((open_or_source_of_mem_modes hm hx).resolve_right (hsrc x))
    ((open_or_source_of_mem_modes hm' hy).resolve_right (hsrc y))

/-! ## The change modes without a change output and with transparent change -/

/-- The conditions for a change mode of the list without a change output. If the change mode `m`
of the list has no change output, then the caller gave no change memo, and no value pool is a source
value pool. -/
theorem of_not_hasChangeOutput {m : ChangeMode}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src) (hno : ¬ m.HasChangeOutput) :
    hasMemo = false ∧ ∀ x, src.pools x = false := by
  obtain ⟨_, _, h, _, hstart⟩ := s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  rw [h] at hm
  rcases mem_baseListOf_iff.mp hm with ⟨hb, _⟩ | ⟨t, _, rfl⟩
  · exact hstart hb
  · exact absurd t.hasChangeOutput_toMode hno

/-- With a source value pool, every change mode of the list has a change output. Let
`src.pools x = true` for some value pool `x`. Then `m.HasChangeOutput` holds for every change mode
`m` of the list. -/
theorem hasChangeOutput_of_source {x : Pool} (hx : src.pools x = true) {m : ChangeMode}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src) : m.HasChangeOutput :=
  Decidable.byContradiction fun hno =>
    Bool.eq_false_iff.mp ((of_not_hasChangeOutput hm hno).2 x) hx

/-- With a change memo, every change mode of the list has a change output. Let
`hasMemo = true`. Then `m.HasChangeOutput` holds for every change mode `m` of the list. -/
theorem hasChangeOutput_of_hasMemo (hmemo : hasMemo = true) {m : ChangeMode}
    (hm : m ∈ s.modes hasMemo closures canReceive po k src) : m.HasChangeOutput :=
  Decidable.byContradiction fun hno =>
    Bool.eq_false_iff.mp (of_not_hasChangeOutput hm hno).1 hmemo

/-- With a change memo, and with a source class with coinbase outputs, no change mode of the list
has a transparent change output. Let `hasMemo = true` or `src.coinbase = true`. Then
`m.transparentOutputSizes = []` for every change mode `m` of the list. -/
theorem transparentOutputSizes_of_mem_modes (h : hasMemo = true ∨ src.coinbase = true)
    {m : ChangeMode} (hm : m ∈ s.modes hasMemo closures canReceive po k src) :
    m.transparentOutputSizes = [] := by
  obtain ⟨_, _, he, hout, _⟩ := s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  rw [he] at hm
  rcases hout with rfl | ⟨_, hmemo, hcb⟩
  · rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨t, ht, rfl⟩
    · rfl
    · obtain ⟨_, _, rfl⟩ := List.mem_map.mp ht
      rfl
  · rw [hmemo, hcb] at h
    exact absurd h (by decide)

/-- With a source class with post-quantum outputs, every transparent change output of the list has
the kind `postQuantum`. Let `src.postQuantum = true`. If the change mode with the transparent change
output `o` is in the list, then `o.IsPostQuantum` holds. The successor of a change mode of the list
is itself in the list, so the statement also covers a transparent successor. -/
theorem isPostQuantum_of_mem_modes (hpq : src.postQuantum = true) {o : TransparentChange}
    (hm : .transparent o ∈ s.modes hasMemo closures canReceive po k src) : o.IsPostQuantum := by
  obtain ⟨_, _, he, hout, _⟩ := s.exists_modes_eq_baseListOf hasMemo closures canReceive po k src
  rw [he] at hm
  have hmem := transparent_mem_of_mem_baseListOf hm
  rcases hout with rfl | ⟨rfl, _⟩
  · obtain ⟨_, _, h⟩ := List.mem_map.mp hmem
    nomatch h
  · obtain ⟨o', ho', h⟩ := List.mem_map.mp hmem
    rw [transparentChange?_of_postQuantum hpq, Option.mem_toList, Option.map_eq_some_iff] at ho'
    obtain ⟨p, _, hp⟩ := ho'
    rw [← Successor.transparent.inj h, ← hp]
    exact p.isPostQuantum_toTransparentChange

/-! ## The attempt in the value pool of the payments -/

/-- The list for the kind `paymentPool` and the notes of one value pool. If the account can receive
change in the value pool `x`, then the list for the notes of `x` alone is one shielded change output
in `x`. -/
theorem modes_paymentPool_of_canReceive {x : Pool} (hx : canReceive x = true) :
    s.modes hasMemo closures canReceive po .paymentPool (.ofPools (PoolSet.single x)) =
      [.shielded x .one] := by
  have hU : ∃ y, PoolSet.single x y = true := ⟨x, PoolSet.single_self x⟩
  have hf : (PoolSet.single x).members.filter canReceive = [x] := by
    rw [PoolSet.members_single, List.filter_cons_of_pos hx, List.filter_nil]
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      [.shielded x] :=
    congrArg (List.map Successor.shielded)
      ((changePools_paymentPool hU (by rw [hf]; exact List.cons_ne_nil _ _)).trans hf)
  rw [modes_of_source_or_memo rfl (Or.inl hU), hs,
    ite_eq_right fun h => List.cons_ne_nil _ _ h.1]
  rfl

/-- The list for the kind `paymentPool` and the notes of one value pool in which the account cannot
receive change. If `canReceive x = false`, then the list for the notes of `x` alone is the list for
the kind `general` and the notes of `x` alone. -/
theorem modes_paymentPool_of_not_canReceive {x : Pool} (hx : canReceive x = false) :
    s.modes hasMemo closures canReceive po .paymentPool (.ofPools (PoolSet.single x)) =
      s.modes hasMemo closures canReceive po .general (.ofPools (PoolSet.single x)) := by
  have hU : ∃ y, PoolSet.single x y = true := ⟨x, PoolSet.single_self x⟩
  have hf : (PoolSet.single x).members.filter canReceive = [] := by
    rw [PoolSet.members_single, List.filter_cons_of_neg (Bool.eq_false_iff.mp hx), List.filter_nil]
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      s.shieldedChange closures canReceive .general (.ofPools (PoolSet.single x)) :=
    congrArg (List.map Successor.shielded) ((changePools_general hU (Or.inr hf)).trans
      (changePools_general hU (Or.inl rfl)).symm)
  rw [modes_of_source_or_memo rfl (Or.inl hU), modes_of_source_or_memo rfl (Or.inl hU), hs]

end ChangeStrategy

/-! ## The guarantees of the fixed context with the lists of a change strategy -/

namespace SearchContext

/-- The guarantees of the fixed context with the lists of a change strategy.

Hypotheses, about the fixed context `sc` without regard to its lists: no usable value pool is in the
state "not active"; every value pool that holds a payment is usable; no value pool in the first or
the second stage of closure holds a payment; and the account can receive change only in a usable
value pool that is not in the second stage of closure. They are facts of the rule context of the
kind `general`, and the rule context of the other kind has the same closure states, payouts, usable
value pools and value pools in which the account can receive change.

Conclusion: for every change strategy `s`, the fixed context `sc.withStrategy s` has the
guarantees. The theorem has no hypothesis on `s`. -/
theorem guarantees_withStrategy {sc : SearchContext} (s : ChangeStrategy)
    (hactive : (sc.ruleContext .general).UsableActive)
    (hpay : (sc.ruleContext .general).PaymentsUsable)
    (hclosed : (sc.ruleContext .general).NoClosedPoolPayment)
    (hrecv : (sc.ruleContext .general).ReceiveChangeUsable) :
    (sc.withStrategy s).Guarantees where
  rules := fun _ =>
    { usableActive := hactive
      paymentsUsable := hpay
      noClosedPoolPayment := hclosed
      receiveChangeUsable := hrecv
      listedCanReceiveChange := fun _ _ hm _ hx => ChangeStrategy.canReceive_of_mem_modes hm hx
      listedFirstStageSource := fun _ _ hm _ hx hfirst =>
        (ChangeStrategy.open_or_source_of_mem_modes hm hx).resolve_left fun hopen =>
          Closure.noConfusion (hopen.symm.trans hfirst) }
  baseLists := s.baseList_modes sc.settings.hasMemo sc.closures sc.canReceiveChange sc.payouts
  paymentPoolChange := fun x _ hx m hm _ => by
    have hm' : m ∈ [ChangeMode.shielded x .one] :=
      (ChangeStrategy.modes_paymentPool_of_canReceive hx).subst (motive := fun l => m ∈ l) hm
    rw [List.mem_singleton.mp hm']
    exact ChangeMode.changePool_destination_shielded x .one
  paymentPoolFallback := fun _ _ hx => ChangeStrategy.modes_paymentPool_of_not_canReceive hx

end SearchContext

end InputSelection
