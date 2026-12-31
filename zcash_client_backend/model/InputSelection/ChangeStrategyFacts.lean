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
  output (`ChangeStrategy.changeOutputs_cases`). With the policy `transparentChangeAllowed`, they
  are the transparent change output only without shielded change. Each change output occurs once,
  and the transparent change output is the only change output of its list
  (`ChangeStrategy.changeOutputs_nodup`). The list has no split, and its successors follow
  (`ChangeStrategy.baseList_modes`). When `startsWithoutChange` is `true`, the first change mode of
  the list has no change output (`ChangeStrategy.modes_of_startsWithoutChange`). When it is `false`,
  every change mode of the list has a change output
  (`ChangeStrategy.hasChangeOutput_of_not_startsWithoutChange`).
* The shielded change goes to a value pool in which the account can receive change, and to a value
  pool that is open or a source value pool (`ChangeStrategy.canReceive_of_mem_modes`,
  `ChangeStrategy.open_or_source_of_mem_modes`). It goes to a value pool in the first stage of
  closure only when the notes of that value pool are the only source class
  (`ChangeStrategy.onlySource_of_mem_modes`). For an attempt of the kind `general`,
  `ChangeStrategy.shieldedChange` is empty exactly when the account can receive change in no open
  value pool and in no value pool in the first stage of closure whose notes are the only source
  class (`ChangeStrategy.shieldedChange_eq_nil_iff`). It does not depend on the policy: with the
  policy `requireTransparentChange`, the list has no shielded change, also when
  `ChangeStrategy.shieldedChange` is not empty. Without a source value pool and with at most one
  open value pool, all shielded change of the list goes to one value pool
  (`ChangeStrategy.changePool_eq_of_mem_modes`). For the attempt in the value pool of the payments,
  it goes to that value pool when the account can receive change there
  (`ChangeStrategy.changePool_eq_of_mem_modes_paymentPool`).
* With a change memo, or a source class with coinbase outputs, or the policy `shieldChange`, no
  change mode of the list has a transparent change output
  (`ChangeStrategy.transparentOutputSizes_of_mem_modes`). With a source class with post-quantum
  outputs, every transparent change output of the list is a post-quantum change output
  (`ChangeStrategy.isPostQuantum_of_mem_modes`). With the policy `requireTransparentChange`, no
  change mode of the list has shielded change (`ChangeStrategy.changePool_eq_none_of_mem_modes`),
  and the list is empty with a change memo when `startsWithoutChange` is `false`
  (`ChangeStrategy.modes_eq_nil_of_requireTransparentChange`). With the policy
  `transparentChangeAllowed`, there is no shielded change when the list has a transparent change
  output (`ChangeStrategy.shieldedChange_eq_nil_of_mem_modes`).
* The fixed context with the lists of a change strategy has the guarantees when the closure states,
  the usable value pools, the payouts and the value pools in which the account can receive change
  satisfy the four facts that are not about a list (`SearchContext.guarantees_withStrategy`).

No definition or theorem of this module names a particular value pool or a kind of transparent
output.
-/

namespace InputSelection

namespace ChangeStrategy

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet}
  {k : AttemptKind} {startsWithoutChange hasMemo : Bool} {src : SourceSummary}

/-! ## The value pools of the shielded change -/

/-- The value pools of `generalPools`. If `x` is an element of
`generalPools closures canReceive src`, then `canReceive x = true`, and `x` is open or its notes are
the only source class: `closures x = .notClosed` or `src.OnlySource x`. -/
theorem of_mem_generalPools {x : Pool} (h : x ∈ generalPools closures canReceive src) :
    canReceive x = true ∧ (closures x = .notClosed ∨ src.OnlySource x) := by
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen, PoolClosures.mem_poolsIn_iff, Bool.and_eq_true] at h
    exact ⟨h.1.2, Or.inr (of_decide_eq_true h.1.1)⟩
  · rw [generalPools_of_open hopen, PoolClosures.mem_poolsIn_iff] at h
    exact ⟨h.1, Or.inl h.2⟩

/-- The list `generalPools closures canReceive src` has each value pool at most once. -/
theorem nodup_generalPools (closures : PoolClosures) (canReceive : PoolSet) (src : SourceSummary) :
    (generalPools closures canReceive src).Nodup := by
  have hin : ∀ state V, (closures.poolsIn state V).Nodup := fun _ V =>
    List.pairwise_reverse.mpr ((V.nodup_members.filter _).imp fun h => h.symm)
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen]
    exact hin _ _
  · rw [generalPools_of_open hopen]
    exact hin _ _

/-- The forms of `changePools`: the value pools of `sourcePools`, or the value pools of
`generalPools`, or the value pools of `generalPools` with the fallback value pool first. -/
theorem changePools_cases (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    s.changePools closures canReceive k src = sourcePools closures canReceive src ∨
      s.changePools closures canReceive k src = generalPools closures canReceive src ∨
      (s.fallbackPool ∈ generalPools closures canReceive src ∧
        s.changePools closures canReceive k src =
          s.fallbackPool :: (generalPools closures canReceive src).erase s.fallbackPool) := by
  unfold changePools
  split
  · split
    · exact Or.inl rfl
    · exact Or.inr (Or.inl rfl)
  · split
    next h => exact Or.inr (Or.inr ⟨h, rfl⟩)
    next => exact Or.inr (Or.inl rfl)

/-- The value pools of `changePools`. If `x` is an element of
`s.changePools closures canReceive k src`, then three facts hold: `canReceive x = true`; `x` is open
or a source value pool, `closures x = .notClosed` or `src.pools x = true`; and if `x` is in the
first stage of closure, then the notes of `x` are the only source class, `src.OnlySource x`. -/
theorem of_mem_changePools {x : Pool} (h : x ∈ s.changePools closures canReceive k src) :
    canReceive x = true ∧ (closures x = .notClosed ∨ src.pools x = true) ∧
      (closures x = .firstStage → src.OnlySource x) := by
  have hgeneral : x ∈ generalPools closures canReceive src →
      canReceive x = true ∧ (closures x = .notClosed ∨ src.pools x = true) ∧
        (closures x = .firstStage → src.OnlySource x) := fun hx =>
    have ⟨hrecv, hor⟩ := of_mem_generalPools hx
    ⟨hrecv, hor.imp_right SourceSummary.OnlySource.pools_eq_true, fun hfirst =>
      hor.resolve_left fun hopen => Closure.noConfusion (hopen.symm.trans hfirst)⟩
  rcases s.changePools_cases closures canReceive k src with he | he | ⟨hf, he⟩ <;> rw [he] at h
  · obtain ⟨hU, hrecv, honly⟩ := mem_sourcePools_iff.mp h
    exact ⟨hrecv, Or.inr hU, honly⟩
  · exact hgeneral h
  · rcases List.mem_cons.mp h with rfl | h
    · exact hgeneral hf
    · exact hgeneral (List.mem_of_mem_erase h)

/-- The list `s.changePools closures canReceive k src` has each value pool at most once. -/
theorem nodup_changePools (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) : (s.changePools closures canReceive k src).Nodup := by
  have hg := nodup_generalPools closures canReceive src
  rcases s.changePools_cases closures canReceive k src with he | he | ⟨_, he⟩ <;> rw [he]
  · exact src.pools.nodup_members.filter _
  · exact hg
  · exact List.nodup_cons.mpr ⟨fun h => (hg.mem_erase_iff.mp h).1 rfl, hg.erase _⟩

/-! ## The form of the list -/

/-- The change outputs of the list have one of two forms. They are the shielded change, and the
policy is not `requireTransparentChange`. Or they are the transparent change output that the
transaction can have, the policy is not `shieldChange`, and with the policy
`transparentChangeAllowed` there is no shielded change. -/
theorem changeOutputs_cases (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    (s.changeOutputs hasMemo closures canReceive k src =
        s.shieldedChange closures canReceive k src ∧ s.policy ≠ .requireTransparentChange) ∨
      (s.changeOutputs hasMemo closures canReceive k src = s.transparentChange hasMemo src ∧
        s.policy ≠ .shieldChange ∧
        (s.policy = .transparentChangeAllowed →
          s.shieldedChange closures canReceive k src = [])) := by
  cases hp : s.policy with
  | shieldChange => exact .inl ⟨changeOutputs_of_shieldChange hp, by decide⟩
  | transparentChangeAllowed =>
    rw [changeOutputs_of_transparentChangeAllowed hp]
    split
    next h => exact .inr ⟨rfl, by decide, fun _ => h⟩
    next => exact .inl ⟨rfl, by decide⟩
  | requireTransparentChange =>
    exact .inr ⟨changeOutputs_of_requireTransparentChange hp, by decide, fun h => nomatch h⟩

/-- The elements of `s.transparentChange hasMemo src`. The change output `t` is one of them exactly
when no source class holds coinbase outputs, the caller gave no change memo, and `t` is the output
of `s.transparentChange? src`. -/
theorem mem_transparentChange_iff {t : Successor} :
    t ∈ s.transparentChange hasMemo src ↔
      src.coinbase = false ∧ hasMemo = false ∧
        ∃ o, s.transparentChange? src = some o ∧ t = .transparent o := by
  unfold transparentChange
  split
  next h =>
    refine ⟨fun ht => absurd ht List.not_mem_nil, fun ⟨hcb, hmemo, _⟩ => ?_⟩
    rw [hcb, hmemo] at h
    exact absurd h (by decide)
  next h =>
    obtain ⟨hcb, hmemo⟩ := not_or.mp h
    rw [List.mem_map]
    exact ⟨fun ⟨o, ho, ht⟩ => ⟨Bool.eq_false_iff.mpr hcb, Bool.eq_false_iff.mpr hmemo, o,
        Option.mem_toList.mp ho, ht.symm⟩,
      fun ⟨_, _, o, ho, ht⟩ => ⟨o, Option.mem_toList.mpr ho, ht.symm⟩⟩

/-- Each change output of the list occurs once. The list `changeOutputs` has no element twice. If a
transparent change output is an element of it, then that is the only element. So the list of change
modes has each value pool at most once, and at most one transparent change output, which is never in
one list with shielded change. -/
theorem changeOutputs_nodup (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    (s.changeOutputs hasMemo closures canReceive k src).Nodup ∧
      ∀ o, .transparent o ∈ s.changeOutputs hasMemo closures canReceive k src →
        s.changeOutputs hasMemo closures canReceive k src = [.transparent o] := by
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with ⟨h, _⟩ | ⟨h, _⟩ <;> rw [h]
  · refine ⟨List.Pairwise.map _ (fun _ _ hne heq => hne (Successor.shielded.inj heq))
      (s.nodup_changePools closures canReceive k src), fun o ho => ?_⟩
    obtain ⟨_, _, heq⟩ := List.mem_map.mp ho
    nomatch heq
  · unfold transparentChange
    split
    next => exact ⟨List.nodup_nil, fun _ ho => absurd ho List.not_mem_nil⟩
    next =>
      cases s.transparentChange? src with
      | none => exact ⟨List.nodup_nil, fun _ ho => absurd ho List.not_mem_nil⟩
      | some t =>
        refine ⟨List.pairwise_singleton _ _, fun o ho => ?_⟩
        rw [List.mem_singleton.mp ho]
        rfl

/-- The list of change modes is a list without splits, with its successors: `BaseList` holds for
`s.modes startsWithoutChange hasMemo closures canReceive k src`. -/
theorem baseList_modes (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    BaseList (s.modes startsWithoutChange hasMemo closures canReceive k src) :=
  baseList_baseListOf _ _

/-- The list when `startsWithoutChange` is `true`. Its first change mode has no change output, and
its successor is the first element of `changeOutputs`, or `none` when `changeOutputs` is empty. The
change modes with the elements of `changeOutputs` follow. So the list is not empty. -/
theorem modes_of_startsWithoutChange (s : ChangeStrategy) (hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    s.modes true hasMemo closures canReceive k src =
      .noChangeOutput (s.changeOutputs hasMemo closures canReceive k src).head? ::
        (s.changeOutputs hasMemo closures canReceive k src).map Successor.toMode :=
  baseListOf_true _

/-! ## The value pools of the shielded change of the list -/

/-- The shielded change of the list goes to the value pools of `changePools`. If the change of the
change mode `m` of the list goes to the value pool `x`, then `x` is an element of
`s.changePools closures canReceive k src`. -/
theorem mem_changePools_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    x ∈ s.changePools closures canReceive k src := by
  have hmem := shielded_mem_of_mem_baseListOf hm hx
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with ⟨h, _⟩ | ⟨h, _⟩ <;>
    rw [h] at hmem
  · obtain ⟨y, hy, heq⟩ := List.mem_map.mp hmem
    rw [← Successor.shielded.inj heq]
    exact hy
  · obtain ⟨_, _, _, _, heq⟩ := mem_transparentChange_iff.mp hmem
    nomatch heq

/-- The shielded change of the list goes only to a value pool in which the account can receive
change: if the change of the change mode `m` of the list goes to the value pool `x`, then
`canReceive x = true`. -/
theorem canReceive_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    canReceive x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).1

/-- The shielded change of the list goes only to an open value pool or to a source value pool: if
the change of the change mode `m` of the list goes to the value pool `x`, then
`closures x = .notClosed` or `src.pools x = true`. -/
theorem open_or_source_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) :
    closures x = .notClosed ∨ src.pools x = true :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).2.1

/-- The shielded change of the list goes to a value pool in the first stage of closure only when the
notes of that value pool are the only source class. Let the change of the change mode `m` of the
list go to the value pool `x`, and let `closures x = .firstStage`. Then `src.OnlySource x`: `x` is
the only source value pool, and no transparent input class is a source class. -/
theorem onlySource_of_mem_modes {m : ChangeMode} {x : Pool}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x) (hfirst : closures x = .firstStage) :
    src.OnlySource x :=
  (of_mem_changePools (mem_changePools_of_mem_modes hm hx)).2.2 hfirst

/-- Without a source value pool and with at most one open value pool, all shielded change of the
list goes to one value pool. Let no value pool of `src` be a source value pool, and let any two open
value pools be equal. If the changes of the change modes `m` and `m'` of the list go to the value
pools `x` and `y`, then `x = y`. The list has each value pool at most once
(`changeOutputs_nodup`), so it then has at most one shielded change mode. -/
theorem changePool_eq_of_mem_modes (hU : ∀ x, src.pools x = false)
    (hopen : ∀ x y, closures x = .notClosed → closures y = .notClosed → x = y)
    {m m' : ChangeMode} {x y : Pool}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hm' : m' ∈ s.modes startsWithoutChange hasMemo closures canReceive k src)
    (hx : changePool m.destination = some x)
    (hy : changePool m'.destination = some y) : x = y :=
  have hsrc : ∀ z, src.pools z ≠ true := fun z => Bool.eq_false_iff.mp (hU z)
  hopen x y ((open_or_source_of_mem_modes hm hx).resolve_right (hsrc x))
    ((open_or_source_of_mem_modes hm' hy).resolve_right (hsrc y))

/-- When `shieldedChange` is empty for the kind `general`. The list
`s.shieldedChange closures canReceive .general src` is empty exactly when two facts hold for every
value pool `x` in which the account can receive change: `x` is not open, and the notes of `x` are
not the only source class when `x` is in the first stage of closure. The theorem holds for every
policy. With the policy `requireTransparentChange`, the list of the change strategy has no shielded
change, also when `s.shieldedChange` is not empty. -/
theorem shieldedChange_eq_nil_iff (s : ChangeStrategy) (closures : PoolClosures)
    (canReceive : PoolSet) (src : SourceSummary) :
    s.shieldedChange closures canReceive .general src = [] ↔
      ∀ x, canReceive x = true →
        closures x ≠ .notClosed ∧ (closures x = .firstStage → ¬ src.OnlySource x) := by
  have hgeneral : s.changePools closures canReceive .general src = [] ↔
      generalPools closures canReceive src = [] := by
    by_cases hU : ∃ x, src.pools x = true
    · rw [changePools_general hU (.inl rfl)]
    · have hU : ∀ x, src.pools x = false := fun x => Bool.eq_false_iff.mpr fun h => hU ⟨x, h⟩
      by_cases hf : s.fallbackPool ∈ generalPools closures canReceive src
      · rw [changePools_of_fallback hU hf]
        exact ⟨fun h => (nomatch h), fun h => absurd (h ▸ hf) List.not_mem_nil⟩
      · rw [changePools_of_no_fallback hU hf]
  rw [shieldedChange, List.map_eq_nil_iff, hgeneral]
  by_cases hopen : closures.poolsIn .notClosed canReceive = []
  · rw [generalPools_of_no_open hopen]
    simp only [List.eq_nil_iff_forall_not_mem, PoolClosures.mem_poolsIn_iff,
      Bool.and_eq_true, decide_eq_true_eq] at hopen ⊢
    exact ⟨fun h x hx => ⟨fun hc => hopen x ⟨hx, hc⟩, fun hc honly => h x ⟨⟨honly, hx⟩, hc⟩⟩,
      fun h x ⟨⟨honly, hx⟩, hc⟩ => (h x hx).2 hc honly⟩
  · rw [generalPools_of_open hopen]
    refine ⟨fun h => absurd h hopen, fun h => List.eq_nil_iff_forall_not_mem.mpr fun x hx => ?_⟩
    obtain ⟨hrecv, hc⟩ := PoolClosures.mem_poolsIn_iff.mp hx
    exact (h x hrecv).1 hc

/-! ## The change modes without a change output and with transparent change -/

/-- When the list does not start with a change mode without a change output, every change mode of
the list has a change output. Let `startsWithoutChange = false`. Then `m.HasChangeOutput` holds for
every change mode `m` of the list. -/
theorem hasChangeOutput_of_not_startsWithoutChange (hstart : startsWithoutChange = false)
    {m : ChangeMode} (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src) :
    m.HasChangeOutput := by
  rcases mem_baseListOf_iff.mp hm with ⟨hb, _⟩ | ⟨t, _, rfl⟩
  · rw [hstart] at hb
    nomatch hb
  · exact t.hasChangeOutput_toMode

/-- With a change memo, or a source class with coinbase outputs, or the policy `shieldChange`, no
change mode of the list has a transparent change output. Each of the three conditions is enough. Let
`hasMemo = true`, `src.coinbase = true` or `s.policy = .shieldChange`. Then
`m.transparentOutputSizes = []` for every change mode `m` of the list. -/
theorem transparentOutputSizes_of_mem_modes
    (h : hasMemo = true ∨ src.coinbase = true ∨ s.policy = .shieldChange)
    {m : ChangeMode} (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src) :
    m.transparentOutputSizes = [] := by
  rcases mem_baseListOf_iff.mp hm with ⟨_, rfl⟩ | ⟨t, ht, rfl⟩
  · rfl
  · rcases s.changeOutputs_cases hasMemo closures canReceive k src with
      ⟨hout, _⟩ | ⟨hout, hne, _⟩ <;> rw [hout] at ht
    · obtain ⟨_, _, rfl⟩ := List.mem_map.mp ht
      rfl
    · obtain ⟨hcb, hmemo, _⟩ := mem_transparentChange_iff.mp ht
      rw [hcb, hmemo] at h
      exact absurd h (fun h => h.elim (nomatch ·) fun h => h.elim (nomatch ·) hne)

/-- With the policy `requireTransparentChange`, no change mode of the list has shielded change. Let
`s.policy = .requireTransparentChange`. Then `changePool m.destination = none` for every change mode
`m` of the list, with and without a change memo, for every closure states, every set of value pools
in which the account can receive change, both kinds of attempt and every source summary. -/
theorem changePool_eq_none_of_mem_modes (hp : s.policy = .requireTransparentChange)
    {m : ChangeMode} (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src) :
    changePool m.destination = none := by
  cases hx : changePool m.destination with
  | none => rfl
  | some x =>
    have hmem := shielded_mem_of_mem_baseListOf hm hx
    rw [changeOutputs_of_requireTransparentChange hp] at hmem
    obtain ⟨_, _, _, _, heq⟩ := mem_transparentChange_iff.mp hmem
    nomatch heq

/-- With the policy `transparentChangeAllowed`, there is no shielded change when the list has a
transparent change output. Let `s.policy = .transparentChangeAllowed`. If the change mode with the
transparent change output `o` is in the list, then `s.shieldedChange closures canReceive k src` is
empty. -/
theorem shieldedChange_eq_nil_of_mem_modes (hp : s.policy = .transparentChangeAllowed)
    {o : TransparentChange}
    (hm : .transparent o ∈ s.modes startsWithoutChange hasMemo closures canReceive k src) :
    s.shieldedChange closures canReceive k src = [] := by
  have hmem := transparent_mem_of_mem_baseListOf hm
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with ⟨h, _⟩ | ⟨_, _, h⟩
  · rw [h] at hmem
    obtain ⟨_, _, heq⟩ := List.mem_map.mp hmem
    nomatch heq
  · exact h hp

/-- With the policy `requireTransparentChange` and a change memo, a list that does not start with a
change mode without a change output is empty. Let `s.policy = .requireTransparentChange`,
`startsWithoutChange = false` and `hasMemo = true`. Then
`s.modes startsWithoutChange hasMemo closures canReceive k src = []`. -/
theorem modes_eq_nil_of_requireTransparentChange (hp : s.policy = .requireTransparentChange)
    (hstart : startsWithoutChange = false) (hmemo : hasMemo = true) :
    s.modes startsWithoutChange hasMemo closures canReceive k src = [] := by
  rw [modes, changeOutputs_of_requireTransparentChange hp,
    transparentChange_of_coinbase_or_memo (.inr hmemo), hstart]
  rfl

/-- With a source class with post-quantum outputs, every transparent change output of the list has
the kind `postQuantum`. Let `src.postQuantum = true`. If the change mode with the transparent change
output `o` is in the list, then `o.IsPostQuantum` holds. The successor of a change mode of the list
is itself in the list, so the statement also covers a transparent successor. -/
theorem isPostQuantum_of_mem_modes (hpq : src.postQuantum = true) {o : TransparentChange}
    (hm : .transparent o ∈ s.modes startsWithoutChange hasMemo closures canReceive k src) :
    o.IsPostQuantum := by
  have hmem := transparent_mem_of_mem_baseListOf hm
  rcases s.changeOutputs_cases hasMemo closures canReceive k src with ⟨h, _⟩ | ⟨h, _⟩ <;>
    rw [h] at hmem
  · obtain ⟨_, _, h⟩ := List.mem_map.mp hmem
    nomatch h
  · obtain ⟨_, _, o', ho', h⟩ := mem_transparentChange_iff.mp hmem
    rw [transparentChange?_of_postQuantum hpq, Option.map_eq_some_iff] at ho'
    obtain ⟨p, _, hp⟩ := ho'
    rw [Successor.transparent.inj h, ← hp]
    exact p.isPostQuantum_toTransparentChange

/-! ## The attempt in the value pool of the payments -/

/-- The value pools of the shielded change for the kind `paymentPool` and the notes of one value
pool. Let the account be able to receive change in the value pool `x`, and let the notes of `x` be
the only source class. Then the value pools of the shielded change are `x` alone, for every closure
state of `x`. -/
theorem changePools_paymentPool_single {x : Pool} (hx : canReceive x = true) :
    s.changePools closures canReceive .paymentPool (.ofPools (PoolSet.single x)) = [x] := by
  have hf : sourcePools closures canReceive (.ofPools (PoolSet.single x)) = [x] := by
    show (PoolSet.single x).members.filter _ = [x]
    rw [PoolSet.members_single, List.filter_cons_of_pos, List.filter_nil]
    rw [hx, Bool.true_and, decide_eq_true_iff]
    exact fun _ => SourceSummary.onlySource_ofPools_single x
  exact (changePools_paymentPool (by rw [hf]; exact List.cons_ne_nil _ _)).trans hf

/-- The list for the kind `paymentPool` and the notes of one value pool. Let the policy not be
`requireTransparentChange`. If the account can receive change in the value pool `x`, then the list
for the notes of `x` alone has one change output, which is shielded and in `x`. When
`startsWithoutChange` is `true`, a change mode without a change output comes before it. -/
theorem modes_paymentPool_of_canReceive (hp : s.policy ≠ .requireTransparentChange) {x : Pool}
    (hx : canReceive x = true) :
    s.modes startsWithoutChange hasMemo closures canReceive .paymentPool
        (.ofPools (PoolSet.single x)) =
      baseListOf startsWithoutChange [.shielded x] := by
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      [.shielded x] :=
    congrArg (List.map Successor.shielded) (changePools_paymentPool_single hx)
  refine congrArg (baseListOf startsWithoutChange) ?_
  rcases s.changeOutputs_cases hasMemo closures canReceive .paymentPool
    (.ofPools (PoolSet.single x)) with ⟨h, _⟩ | ⟨_, hne, h⟩
  · exact h.trans hs
  · have hallowed : s.policy = .transparentChangeAllowed := by
      cases hq : s.policy with
      | shieldChange => exact absurd hq hne
      | transparentChangeAllowed => rfl
      | requireTransparentChange => exact absurd hq hp
    rw [h hallowed] at hs
    nomatch hs

/-- The shielded change of the list for the kind `paymentPool` and the notes of one value pool. Let
the account be able to receive change in the value pool `x`. If the change of the change mode `m` of
the list for the notes of `x` alone goes to the value pool `y`, then `y = x`. -/
theorem changePool_eq_of_mem_modes_paymentPool {x y : Pool} (hx : canReceive x = true)
    {m : ChangeMode}
    (hm : m ∈ s.modes startsWithoutChange hasMemo closures canReceive .paymentPool
      (.ofPools (PoolSet.single x)))
    (hy : changePool m.destination = some y) : y = x := by
  have hmem : y ∈ s.changePools closures canReceive .paymentPool (.ofPools (PoolSet.single x)) :=
    mem_changePools_of_mem_modes hm hy
  rw [changePools_paymentPool_single hx] at hmem
  exact List.mem_singleton.mp hmem

/-- The list for the kind `paymentPool` and the notes of one value pool in which the account cannot
receive change. If `canReceive x = false`, then the list for the notes of `x` alone is the list for
the kind `general` and the notes of `x` alone. -/
theorem modes_paymentPool_of_not_canReceive {x : Pool} (hx : canReceive x = false) :
    s.modes startsWithoutChange hasMemo closures canReceive .paymentPool
        (.ofPools (PoolSet.single x)) =
      s.modes startsWithoutChange hasMemo closures canReceive .general
        (.ofPools (PoolSet.single x)) := by
  have hU : ∃ y, (SourceSummary.ofPools (PoolSet.single x)).pools y = true :=
    ⟨x, PoolSet.single_self x⟩
  have hf : sourcePools closures canReceive (.ofPools (PoolSet.single x)) = [] := by
    refine List.eq_nil_iff_forall_not_mem.mpr fun y hy => ?_
    obtain ⟨hy, hrecv, _⟩ := mem_sourcePools_iff.mp hy
    rw [(PoolSet.single_eq_true_iff x y).mp hy, hx] at hrecv
    nomatch hrecv
  have hs : s.shieldedChange closures canReceive .paymentPool (.ofPools (PoolSet.single x)) =
      s.shieldedChange closures canReceive .general (.ofPools (PoolSet.single x)) :=
    congrArg (List.map Successor.shielded) ((changePools_general hU (Or.inr hf)).trans
      (changePools_general hU (Or.inl rfl)).symm)
  refine congrArg (baseListOf startsWithoutChange) ?_
  unfold changeOutputs
  rw [hs]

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
      listedFirstStageOnlySource := fun _ _ hm _ hx hfirst =>
        ChangeStrategy.onlySource_of_mem_modes hm hx hfirst }
  baseLists := s.baseList_modes _ sc.settings.hasMemo sc.closures sc.canReceiveChange
  paymentPoolChange := fun _ _ hx _ hm _ hy =>
    ChangeStrategy.changePool_eq_of_mem_modes_paymentPool hx hm hy
  paymentPoolFallback := fun _ _ hx => ChangeStrategy.modes_paymentPool_of_not_canReceive hx

end SearchContext

end InputSelection
