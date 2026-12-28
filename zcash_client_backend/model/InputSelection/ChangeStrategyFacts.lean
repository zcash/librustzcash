import InputSelection.ChangeStrategy

/-!
# The facts about the list of change modes of a change strategy

This module holds the facts about the list of change modes of a change strategy of the wallet
(`ChangeStrategy.modes`), and the guarantees of the fixed context of a search with the lists of a
change strategy (`SearchContext.withStrategy`). The facts hold for every change strategy, with and
without a change memo, for every closure states, and for every set of value pools in which the
account can receive change.

* The form of the list: change modes with one change output, after a change mode without a change
  output or alone. The change outputs are the shielded change outputs, or the one transparent change
  output (`ChangeStrategy.changeOutputs_cases`). With the policy `shieldChange`, they are the
  shielded change outputs (`ChangeStrategy.changeOutputs_of_shieldChange`). Each change output
  occurs once, and the transparent change output is the only change output of its list
  (`ChangeStrategy.changeOutputs_nodup`). The list has no split, and its successors follow
  (`ChangeStrategy.baseList_modes`). Without a change memo, the first change mode of the list has no
  change output (`ChangeStrategy.modes_of_not_hasMemo`).
* The shielded change goes to a value pool in which the account can receive change, and to a value
  pool that is open or a source value pool (`ChangeStrategy.canReceive_of_mem_modes`,
  `ChangeStrategy.open_or_source_of_mem_modes`). Without a source value pool and with at most one
  open value pool, all shielded change of the list goes to one value pool
  (`ChangeStrategy.changePool_eq_of_mem_modes`). For the attempt in the value pool of the payments,
  it goes to that value pool when the account can receive change there
  (`ChangeStrategy.changePool_eq_of_mem_modes_paymentPool`).
* With a change memo, every change mode of the list has a change output
  (`ChangeStrategy.hasChangeOutput_of_hasMemo`). With a change memo, or a source class with coinbase
  outputs, or the policy `shieldChange`, no change mode of the list has a transparent change output
  (`ChangeStrategy.transparentOutputSizes_of_mem_modes`). With a source class with post-quantum
  outputs, every transparent change output of the list is a post-quantum change output
  (`ChangeStrategy.isPostQuantum_of_mem_modes`).
* The fixed context with the lists of a change strategy has the guarantees when the closure states,
  the usable value pools, the payouts and the value pools in which the account can receive change
  satisfy the four facts that are not about a list (`SearchContext.guarantees_withStrategy`).

No definition or theorem of this module names a particular value pool or a kind of transparent
output.
-/

namespace InputSelection

namespace ChangeStrategy

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet}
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

/-- The change outputs of the list have one of two forms. They are the shielded change. Or they are
the transparent change output, the caller gave no change memo, no source class holds coinbase
outputs, and the policy is not `shieldChange`. -/
theorem changeOutputs_cases (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    s.changeOutputs hasMemo closures canReceive k src =
        s.shieldedChange closures canReceive k src ∨
      (s.changeOutputs hasMemo closures canReceive k src = s.transparentChange src ∧
        hasMemo = false ∧ src.coinbase = false ∧ s.policy ≠ .shieldChange) := by
  unfold changeOutputs
  split
  next => exact Or.inl rfl
  next h =>
    obtain ⟨hcb, hmemo⟩ := not_or.mp h
    have hmemo := Bool.eq_false_iff.mpr hmemo
    have hcb := Bool.eq_false_iff.mpr hcb
    split
    · split
      next h => exact Or.inr ⟨rfl, hmemo, hcb, h.2⟩
      next => exact Or.inl rfl
    · split
      next h =>
        refine Or.inr ⟨rfl, hmemo, hcb, fun hp => ?_⟩
        rw [hp] at h
        rcases h with h | ⟨h, _⟩ <;> nomatch h
      next => exact Or.inl rfl

/-- With the policy `shieldChange`, the change outputs of the list are the shielded change. This
holds with and without a change memo, for every closure states, every set of value pools in which
the account can receive change, both kinds of attempt and every source summary. -/
theorem changeOutputs_of_shieldChange (hp : s.policy = .shieldChange) (hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (k : AttemptKind)
    (src : SourceSummary) :
    s.changeOutputs hasMemo closures canReceive k src =
      s.shieldedChange closures canReceive k src :=
  (s.changeOutputs_cases hasMemo closures canReceive k src).resolve_right
    fun ⟨_, _, _, hne⟩ => hne hp

/-- Each change output of the list occurs once. The list `changeOutputs` has no element twice. If a
transparent change output is an element of it, then that is the only element. So the list of change
modes has each value pool at most once, and at most one transparent change output, which is never in
one list with shielded change. -/
theorem changeOutputs_nodup (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    (s.changeOutputs hasMemo closures canReceive k src).Nodup ∧
      ∀ o, .transparent o ∈ s.changeOutputs hasMemo closures canReceive k src →
        s.changeOutputs hasMemo closures canReceive k src = [.transparent o] := by
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with h | ⟨h, _⟩ <;> rw [h]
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
`s.modes hasMemo closures canReceive k src`. -/
theorem baseList_modes (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    BaseList (s.modes hasMemo closures canReceive k src) :=
  baseList_baseListOf _ _

/-- The list without a change memo. Its first change mode has no change output, and its successor is
the first element of `changeOutputs`, or `none` when `changeOutputs` is empty. The change modes with
the elements of `changeOutputs` follow. So the list is not empty. -/
theorem modes_of_not_hasMemo (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    s.modes false closures canReceive k src =
      .noChangeOutput (s.changeOutputs false closures canReceive k src).head? ::
        (s.changeOutputs false closures canReceive k src).map Successor.toMode :=
  baseListOf_true _

/-! ## The value pools of the shielded change of the list -/

/-- The shielded change of the list goes to the value pools of `changePools`. If the change of the
change mode `m` of the list goes to the value pool `x`, then `x` is an element of
`s.changePools closures canReceive k src.pools`. -/
theorem mem_changePools_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    x ∈ s.changePools closures canReceive k src.pools := by
  have hmem := shielded_mem_of_mem_baseListOf hm hx
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with h | ⟨h, _⟩ <;>
    rw [h] at hmem
  · obtain ⟨y, hy, heq⟩ := List.mem_map.mp hmem
    rw [← Successor.shielded.inj heq]
    exact hy
  · obtain ⟨_, _, heq⟩ := List.mem_map.mp hmem
    nomatch heq

/-- The shielded change of the list goes only to a value pool in which the account can receive
change: if the change of the change mode `m` of the list goes to the value pool `x`, then
`canReceive x = true`. -/
theorem canReceive_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    canReceive x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).1

/-- The shielded change of the list goes only to an open value pool or to a source value pool: if
the change of the change mode `m` of the list goes to the value pool `x`, then
`closures x = .notClosed` or `src.pools x = true`. -/
theorem open_or_source_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    closures x = .notClosed ∨ src.pools x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).2

/-- Without a source value pool and with at most one open value pool, all shielded change of the
list goes to one value pool. Let no value pool of `src` be a source value pool, and let any two open
value pools be equal. If the changes of the change modes `m` and `m'` of the list go to the value
pools `x` and `y`, then `x = y`. The list has each value pool at most once
(`changeOutputs_nodup`), so it then has at most one shielded change mode. -/
theorem changePool_eq_of_mem_modes (hU : ∀ x, src.pools x = false)
    (hopen : ∀ x y, closures x = .notClosed → closures y = .notClosed → x = y)
    {m m' : ChangeMode} {x y : Pool} (hm : m ∈ s.modes hasMemo closures canReceive k src)
    (hm' : m' ∈ s.modes hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x)
    (hy : changePool m'.destination = some y) : x = y :=
  have hsrc : ∀ z, src.pools z ≠ true := fun z => Bool.eq_false_iff.mp (hU z)
  hopen x y ((open_or_source_of_mem_modes hm hx).resolve_right (hsrc x))
    ((open_or_source_of_mem_modes hm' hy).resolve_right (hsrc y))

/-! ## The change modes without a change output and with transparent change -/

/-- With a change memo, every change mode of the list has a change output. Let
`hasMemo = true`. Then `m.HasChangeOutput` holds for every change mode `m` of the list. -/
theorem hasChangeOutput_of_hasMemo (hmemo : hasMemo = true) {m : ChangeMode}
    (hm : m ∈ s.modes hasMemo closures canReceive k src) : m.HasChangeOutput := by
  rcases mem_baseListOf_iff.mp hm with ⟨hb, _⟩ | ⟨t, _, rfl⟩
  · rw [hmemo] at hb
    nomatch hb
  · exact t.hasChangeOutput_toMode

/-- With a change memo, or a source class with coinbase outputs, or the policy `shieldChange`, no
change mode of the list has a transparent change output. Each of the three conditions is enough. Let
`hasMemo = true`, `src.coinbase = true` or `s.policy = .shieldChange`. Then
`m.transparentOutputSizes = []` for every change mode `m` of the list. -/
theorem transparentOutputSizes_of_mem_modes
    (h : hasMemo = true ∨ src.coinbase = true ∨ s.policy = .shieldChange)
    {m : ChangeMode} (hm : m ∈ s.modes hasMemo closures canReceive k src) :
    m.transparentOutputSizes = [] := by
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with
    hout | ⟨_, hmemo, hcb, hne⟩
  · rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨t, ht, rfl⟩
    · rfl
    · rw [hout] at ht
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp ht
      rfl
  · rcases h with h | h | h
    · rw [hmemo] at h
      nomatch h
    · rw [hcb] at h
      nomatch h
    · exact absurd h hne

/-- With a source class with post-quantum outputs, every transparent change output of the list has
the kind `postQuantum`. Let `src.postQuantum = true`. If the change mode with the transparent change
output `o` is in the list, then `o.IsPostQuantum` holds. The successor of a change mode of the list
is itself in the list, so the statement also covers a transparent successor. -/
theorem isPostQuantum_of_mem_modes (hpq : src.postQuantum = true) {o : TransparentChange}
    (hm : .transparent o ∈ s.modes hasMemo closures canReceive k src) : o.IsPostQuantum := by
  have hmem := transparent_mem_of_mem_baseListOf hm
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with h | ⟨h, _⟩ <;>
    rw [h] at hmem
  · obtain ⟨_, _, h⟩ := List.mem_map.mp hmem
    nomatch h
  · obtain ⟨o', ho', h⟩ := List.mem_map.mp hmem
    rw [transparentChange?_of_postQuantum hpq, Option.mem_toList, Option.map_eq_some_iff] at ho'
    obtain ⟨p, _, hp⟩ := ho'
    rw [← Successor.transparent.inj h, ← hp]
    exact p.isPostQuantum_toTransparentChange

/-! ## The attempt in the value pool of the payments -/

/-- The value pools of the shielded change for the kind `paymentPool` and one source value pool. Let
the account be able to receive change in the value pool `x`, and let `x` be the only source value
pool. Then the value pools of the shielded change are `x` alone. -/
theorem changePools_paymentPool_single {x : Pool} (hx : canReceive x = true) :
    s.changePools closures canReceive .paymentPool (PoolSet.single x) = [x] := by
  have hf : (PoolSet.single x).members.filter canReceive = [x] := by
    rw [PoolSet.members_single, List.filter_cons_of_pos hx, List.filter_nil]
  exact (changePools_paymentPool ⟨x, PoolSet.single_self x⟩
    (by rw [hf]; exact List.cons_ne_nil _ _)).trans hf

/-- The list for the kind `paymentPool` and the notes of one value pool. If the account can receive
change in the value pool `x`, then the list for the notes of `x` alone has one change output, which
is shielded and in `x`. Without a change memo, a change mode without a change output comes before
it. -/
theorem modes_paymentPool_of_canReceive {x : Pool} (hx : canReceive x = true) :
    s.modes hasMemo closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      baseListOf (!hasMemo) [.shielded x] := by
  have hU : ∃ y, PoolSet.single x y = true := ⟨x, PoolSet.single_self x⟩
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      [.shielded x] :=
    congrArg (List.map Successor.shielded) (changePools_paymentPool_single hx)
  have hout : s.changeOutputs hasMemo closures canReceive .paymentPool
      (.ofPools (PoolSet.single x)) = [.shielded x] := by
    cases hasMemo with
    | true => rw [changeOutputs_of_coinbase_or_memo (Or.inr rfl), hs]
    | false =>
      rw [changeOutputs_of_source rfl hU, hs, ite_eq_right fun h => List.cons_ne_nil _ _ h.1]
  exact congrArg (baseListOf (!hasMemo)) hout

/-- The shielded change of the list for the kind `paymentPool` and the notes of one value pool. Let
the account be able to receive change in the value pool `x`. If the change of the change mode `m` of
the list for the notes of `x` alone goes to the value pool `y`, then `y = x`. -/
theorem changePool_eq_of_mem_modes_paymentPool {x y : Pool} (hx : canReceive x = true)
    {m : ChangeMode}
    (hm : m ∈ s.modes hasMemo closures canReceive .paymentPool (.ofPools (PoolSet.single x)))
    (hy : changePool m.destination = some y) : y = x := by
  have hmem : y ∈ s.changePools closures canReceive .paymentPool (PoolSet.single x) :=
    mem_changePools_of_mem_modes hm hy
  rw [changePools_paymentPool_single hx] at hmem
  exact List.mem_singleton.mp hmem

/-- The list for the kind `paymentPool` and the notes of one value pool in which the account cannot
receive change. If `canReceive x = false`, then the list for the notes of `x` alone is the list for
the kind `general` and the notes of `x` alone. -/
theorem modes_paymentPool_of_not_canReceive {x : Pool} (hx : canReceive x = false) :
    s.modes hasMemo closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      s.modes hasMemo closures canReceive .general (.ofPools (PoolSet.single x)) := by
  have hU : ∃ y, PoolSet.single x y = true := ⟨x, PoolSet.single_self x⟩
  have hf : (PoolSet.single x).members.filter canReceive = [] := by
    rw [PoolSet.members_single, List.filter_cons_of_neg (Bool.eq_false_iff.mp hx), List.filter_nil]
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      s.shieldedChange closures canReceive .general (.ofPools (PoolSet.single x)) :=
    congrArg (List.map Successor.shielded) ((changePools_general hU (Or.inr hf)).trans
      (changePools_general hU (Or.inl rfl)).symm)
  refine congrArg (baseListOf (!hasMemo)) ?_
  cases hasMemo with
  | true =>
    rw [changeOutputs_of_coinbase_or_memo (Or.inr rfl),
      changeOutputs_of_coinbase_or_memo (Or.inr rfl), hs]
  | false => rw [changeOutputs_of_source rfl hU, changeOutputs_of_source rfl hU, hs]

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
  baseLists := s.baseList_modes sc.settings.hasMemo sc.closures sc.canReceiveChange
  paymentPoolChange := fun _ _ hx _ hm _ hy =>
    ChangeStrategy.changePool_eq_of_mem_modes_paymentPool hx hm hy
  paymentPoolFallback := fun _ _ hx => ChangeStrategy.modes_paymentPool_of_not_canReceive hx

end SearchContext

end InputSelection
