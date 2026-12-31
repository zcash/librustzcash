import InputSelection.SearchContext

/-!
# The change strategies of the wallet and their lists of change modes

This module defines the policy of a change strategy for transparent change
(`TransparentChangePolicy`), a change strategy of the wallet (`ChangeStrategy`), and the list of
change modes that it lists for a payment when it is asked for one change output
(`ChangeStrategy.modes`). The list is a function of the change strategy, whether the list starts
with a change mode without a change output, whether the caller gave a change memo, the closure
states, the value pools in which the account can receive change, the kind of the attempt and the
source summary.

The parts of the list are:

* the value pools of the shielded change, most preferred first (`ChangeStrategy.changePools`), with
  one shielded change output in each (`ChangeStrategy.shieldedChange`). For a transaction with a
  source value pool, they depend on the kind of the attempt. Without a source value pool, the
  fallback value pool comes first when `ChangeStrategy.generalPools` holds it. They have a value
  pool in the first stage of closure only when its notes are the only source class of the
  transaction (`SourceSummary.OnlySource`);
* the transparent change output, when the account has one (`ChangeStrategy.transparentChange?`). It
  is a post-quantum change output when a source class holds post-quantum outputs. The list can have
  it only without a change memo and without a source class with coinbase outputs
  (`ChangeStrategy.transparentChange`).

The change outputs of the list are the shielded change or the transparent change output
(`ChangeStrategy.changeOutputs`). The policy of the change strategy says which. The module has one
theorem for each policy:

* `shieldChange`: the shielded change (`ChangeStrategy.changeOutputs_of_shieldChange`);
* `transparentChangeAllowed`: the shielded change; without shielded change, the transparent change
  output (`ChangeStrategy.changeOutputs_of_transparentChangeAllowed`);
* `requireTransparentChange`: the transparent change output
  (`ChangeStrategy.changeOutputs_of_requireTransparentChange`).

With a change memo, or a source class with coinbase outputs, a transaction cannot have a transparent
change output (`ChangeStrategy.transparentChange_of_coinbase_or_memo`). The change outputs are then
the shielded change with the first two policies
(`ChangeStrategy.changeOutputs_of_coinbase_or_memo`), and there is none with the third. No payment
with the third policy spends a coinbase output: no class with coinbase outputs is a source class of
it (`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`).

The list can start with a change mode without a change output, before the change modes with these
change outputs. Whether it does is an argument of the list, `startsWithoutChange`.

The module also defines the fixed context of a search with the lists of a change strategy
(`SearchContext.withStrategy`). In it, a list starts with a change mode without a change output
exactly when the caller gave no change memo. These lists do not depend on the dust action
(`SearchContext.withStrategy_withDustAction`). That fixed context also holds whether the policy is
`requireTransparentChange` (`SearchContext.requiresTransparentChange`).

The list has no value pool in which the account cannot receive change, and no transparent change
output without a receiver of the account or without a known input size. With the policy
`shieldChange`, it has no transparent change output, and with the policy `requireTransparentChange`,
it has no shielded change. The successor of a change mode without a change output is the change mode
after it in the list.

No definition or theorem of this module names a particular value pool or a kind of transparent
output.
-/

namespace InputSelection

/-! ## Change strategies -/

/-- The policy of a change strategy for transparent change. The policy says where the change goes,
if the transaction has change. Under every policy, a transaction with a change memo or with a source
class with coinbase outputs has no transparent change. Transparent change needs a transparent change
output that the account has (`ChangeStrategy.transparentChange?`).

The type `TransparentChangePolicy` of `zcash_client_backend::fees` is another item with this name,
and its values can have other meanings. -/
inductive TransparentChangePolicy where
  /-- The change goes to a value pool, and the list has no transparent change output. -/
  | shieldChange
  /-- The change goes to a value pool, or to the transparent change output when there is no shielded
  change. -/
  | transparentChangeAllowed
  /-- The change goes to the transparent change output, and the list has no shielded change. No
  class with coinbase outputs is a source class of a payment with this policy, and such a payment
  has no sweep. -/
  | requireTransparentChange
  deriving DecidableEq, Repr

/-- A change strategy of the wallet for a payment, as far as its list of change modes depends on it:
its settings, and the transparent change outputs of the account. The trait `ChangeStrategy` of
`zcash_client_backend` is another item with this name. The change strategies of that crate also have
a fee rule, a dust policy and a change memo. This structure has none of them. In the model, they are
values of the fixed context (`SearchContext`), and the list does not depend on the first two. The
structure does not hold whether a list starts with a change mode without a change output, whether
the caller gave a change memo, the closure states and the value pools in which the account can
receive change. They are arguments of the list of change modes (`ChangeStrategy.modes`). A
transparent change output cannot carry a memo.

The two fields for a transparent change output are inputs of the model. The wallet sets them from
the receivers of the account and from the input sizes that it knows. The model has no relation
between them: the first can have an output of any kind, also a post-quantum one, when the second is
`none`. -/
structure ChangeStrategy where
  /-- The policy for transparent change. -/
  policy : TransparentChangePolicy
  /-- The fallback value pool: the first choice for the shielded change of a transaction without a
  source value pool. -/
  fallbackPool : Pool
  /-- The transparent change output of a transaction without a source class with post-quantum
  outputs. It has the kind of the transparent change receiver of the account. The value is `none`
  when the account has no receiver for such an output, and when the wallet does not know the size of
  an input that spends it. -/
  accountTransparentChange? : Option TransparentChange
  /-- The size and the size slot of the transparent change output of a transaction with a source
  class with post-quantum outputs. That output has the kind `postQuantum`
  (`PostQuantumChange.toTransparentChange`). The value is `none` when the account has no
  post-quantum receiver, and when the wallet does not know the size of an input that spends such an
  output. -/
  postQuantumChange? : Option PostQuantumChange

namespace ChangeStrategy

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet}
  {k : AttemptKind} {startsWithoutChange hasMemo : Bool} {src : SourceSummary}

/-! ## The value pools of the shielded change -/

/-- The value pools of the shielded change of a transaction whose attempt has the kind `general`,
without regard to a fallback value pool. The argument `closures` is the closure states, `canReceive`
is the set of the value pools in which the account can receive change, and `src` is the source
summary. The result holds the open value pools of `canReceive`, in the reverse of the pool order. If
there is none, the result holds the value pool of `canReceive` in the first stage of closure whose
notes are the only source class of `src` (`SourceSummary.OnlySource`). When there is no such value
pool either, the result is empty. -/
def generalPools (closures : PoolClosures) (canReceive : PoolSet) (src : SourceSummary) :
    List Pool :=
  if closures.poolsIn .notClosed canReceive = [] then
    closures.poolsIn .firstStage fun x => decide (src.OnlySource x) && canReceive x
  else closures.poolsIn .notClosed canReceive

/-- When the account can receive change in some open value pool, `generalPools` holds the open value
pools in which the account can receive change. -/
theorem generalPools_of_open (h : closures.poolsIn .notClosed canReceive ≠ [])
    (src : SourceSummary) :
    generalPools closures canReceive src = closures.poolsIn .notClosed canReceive :=
  ite_eq_right h

/-- When the account can receive change in no open value pool, `generalPools` holds the value pool
in the first stage of closure in which the account can receive change and whose notes are the only
source class. It is empty when there is no such value pool. -/
theorem generalPools_of_no_open (h : closures.poolsIn .notClosed canReceive = [])
    (src : SourceSummary) :
    generalPools closures canReceive src =
      closures.poolsIn .firstStage fun x => decide (src.OnlySource x) && canReceive x :=
  ite_eq_left h

/-- The source value pools that can hold the shielded change. The argument `closures` is the closure
states, `canReceive` is the set of the value pools in which the account can receive change, and
`src` is the source summary. The result holds, in the pool order, each source value pool `x` with
`canReceive x = true`, except a value pool in the first stage of closure whose notes are not the
only source class of `src`. -/
def sourcePools (closures : PoolClosures) (canReceive : PoolSet) (src : SourceSummary) :
    List Pool :=
  src.pools.members.filter fun x =>
    canReceive x && decide (closures x = .firstStage → src.OnlySource x)

/-- The value pool `x` is an element of `sourcePools closures canReceive src` exactly when `x` is a
source value pool, the account can receive change in `x`, and the notes of `x` are the only source
class if `x` is in the first stage of closure. -/
theorem mem_sourcePools_iff {x : Pool} :
    x ∈ sourcePools closures canReceive src ↔
      src.pools x = true ∧ canReceive x = true ∧
        (closures x = .firstStage → src.OnlySource x) := by
  rw [sourcePools, List.mem_filter, PoolSet.mem_members_iff, Bool.and_eq_true, decide_eq_true_iff]

/-- The value pools of the shielded change, most preferred first. The argument `s` is the change
strategy, `closures` is the closure states, `canReceive` is the set of the value pools in which the
account can receive change, `k` is the kind of the attempt, and `src` is the source summary.

* With a source value pool and the kind `paymentPool`, the result is `sourcePools`: the source value
  pools in which the account can receive change, except a value pool in the first stage of closure
  whose notes are not the only source class. If there is none, the result is that for the kind
  `general`.
* With a source value pool and the kind `general`, the result is `generalPools`.
* Without a source value pool, the result is `generalPools` with the fallback value pool
  `s.fallbackPool` moved to the front, when `generalPools` holds it. The result is then the same for
  both kinds of attempt. -/
def changePools (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) : List Pool :=
  if ∃ x, src.pools x = true then
    if k = .paymentPool ∧ sourcePools closures canReceive src ≠ [] then
      sourcePools closures canReceive src
    else generalPools closures canReceive src
  else if s.fallbackPool ∈ generalPools closures canReceive src then
    s.fallbackPool :: (generalPools closures canReceive src).erase s.fallbackPool
  else generalPools closures canReceive src

/-- For the kind `paymentPool`, `changePools` is `sourcePools` when `sourcePools` is not empty. Some
value pool is then a source value pool. -/
theorem changePools_paymentPool (h : sourcePools closures canReceive src ≠ []) :
    s.changePools closures canReceive .paymentPool src = sourcePools closures canReceive src := by
  obtain ⟨x, hx⟩ := List.exists_mem_of_ne_nil _ h
  rw [changePools, ite_eq_left ⟨x, (mem_sourcePools_iff.mp hx).1⟩, ite_eq_left ⟨rfl, h⟩]

/-- With a source value pool, `changePools` is `generalPools` when the attempt has the kind
`general`, and when `sourcePools` is empty. -/
theorem changePools_general (hU : ∃ x, src.pools x = true)
    (h : k = .general ∨ sourcePools closures canReceive src = []) :
    s.changePools closures canReceive k src = generalPools closures canReceive src := by
  have hn : ¬ (k = .paymentPool ∧ sourcePools closures canReceive src ≠ []) := fun ⟨hk, hne⟩ => by
    rcases h with h | h
    · rw [hk] at h
      nomatch h
    · exact hne h
  rw [changePools, ite_eq_left hU, ite_eq_right hn]

/-- Without a source value pool, `changePools` is `generalPools` with the fallback value pool moved
to the front, when `generalPools` holds the fallback value pool. -/
theorem changePools_of_fallback (hU : ∀ x, src.pools x = false)
    (h : s.fallbackPool ∈ generalPools closures canReceive src) :
    s.changePools closures canReceive k src =
      s.fallbackPool :: (generalPools closures canReceive src).erase s.fallbackPool := by
  rw [changePools, ite_eq_right fun ⟨x, hx⟩ => Bool.eq_false_iff.mp (hU x) hx, ite_eq_left h]

/-- Without a source value pool, `changePools` is `generalPools` when `generalPools` does not hold
the fallback value pool. -/
theorem changePools_of_no_fallback (hU : ∀ x, src.pools x = false)
    (h : s.fallbackPool ∉ generalPools closures canReceive src) :
    s.changePools closures canReceive k src = generalPools closures canReceive src := by
  rw [changePools, ite_eq_right fun ⟨x, hx⟩ => Bool.eq_false_iff.mp (hU x) hx, ite_eq_right h]

/-! ## The change modes with one change output -/

/-- The change modes with one shielded change output that the change strategy can list, most
preferred first: one for each value pool of `changePools`, in its order. The argument `s` is the
change strategy, `closures` is the closure states, `canReceive` is the set of the value pools in
which the account can receive change, `k` is the kind of the attempt, and `src` is the source
summary. The result does not depend on the policy. With the policy `requireTransparentChange`, the
list of the change strategy has none of these change modes, also when the result is not empty. -/
def shieldedChange (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) : List Successor :=
  (s.changePools closures canReceive k src).map .shielded

/-- The transparent change output of a transaction. The argument `s` is the change strategy, and
`src` is the source summary. When a source class holds post-quantum outputs, the result is the
post-quantum change output from `s.postQuantumChange?`. Otherwise the result is
`s.accountTransparentChange?`. It is `none` when the account has no receiver for the output, and
when the wallet does not know the size of an input that spends it. -/
def transparentChange? (s : ChangeStrategy) (src : SourceSummary) : Option TransparentChange :=
  if src.postQuantum = true then s.postQuantumChange?.map PostQuantumChange.toTransparentChange
  else s.accountTransparentChange?

/-- When a source class holds post-quantum outputs, `transparentChange?` is the post-quantum change
output from `s.postQuantumChange?`, and `none` when that value is `none`. -/
theorem transparentChange?_of_postQuantum (hpq : src.postQuantum = true) :
    s.transparentChange? src =
      s.postQuantumChange?.map PostQuantumChange.toTransparentChange :=
  ite_eq_left hpq

/-- When no source class holds post-quantum outputs, `transparentChange?` is
`s.accountTransparentChange?`. -/
theorem transparentChange?_of_not_postQuantum (hpq : src.postQuantum = false) :
    s.transparentChange? src = s.accountTransparentChange? :=
  ite_eq_right (Bool.eq_false_iff.mp hpq)

/-- The change mode with the transparent change output that a transaction can have, as a list with
at most one element. The argument `s` is the change strategy, `hasMemo` is `true` when the caller
gave a change memo, and `src` is the source summary. A transaction with a change memo or with a
source class with coinbase outputs cannot have a transparent change output, and the result is empty.
In the other cases, the result has the output of `s.transparentChange? src`, and is empty when that
value is `none`. -/
def transparentChange (s : ChangeStrategy) (hasMemo : Bool) (src : SourceSummary) :
    List Successor :=
  if src.coinbase = true ∨ hasMemo = true then []
  else (s.transparentChange? src).toList.map .transparent

/-- With a change memo or a source class with coinbase outputs, a transaction cannot have a
transparent change output: `s.transparentChange hasMemo src` is empty. -/
theorem transparentChange_of_coinbase_or_memo (h : src.coinbase = true ∨ hasMemo = true) :
    s.transparentChange hasMemo src = [] :=
  ite_eq_left h

/-- Without a change memo and without a source class with coinbase outputs,
`s.transparentChange false src` has the output of `s.transparentChange? src`, and is empty when that
value is `none`. -/
theorem transparentChange_of_not_coinbase (hcb : src.coinbase = false) :
    s.transparentChange false src = (s.transparentChange? src).toList.map .transparent :=
  ite_eq_right (by rw [hcb]; decide)

/-! ## The list of change modes -/

/-- The change outputs of the list of change modes that a change strategy of the wallet lists for a
payment when it is asked for one change output, most preferred first. The argument `s` is the change
strategy, `hasMemo` is `true` when the caller gave a change memo, `closures` is the closure states,
`canReceive` is the set of the value pools in which the account can receive change, `k` is the kind
of the attempt, and `src` is the source summary. The result depends on the policy of `s`:

* `shieldChange`: the result is `shieldedChange`.
* `transparentChangeAllowed`: the result is `shieldedChange`, and `transparentChange` when
  `shieldedChange` is empty.
* `requireTransparentChange`: the result is `transparentChange`.

The list `transparentChange` is empty with a change memo, with a source class with coinbase outputs,
and when the account has no transparent change output for `src`. -/
def changeOutputs (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) : List Successor :=
  match s.policy with
  | .shieldChange => s.shieldedChange closures canReceive k src
  | .transparentChangeAllowed =>
    if s.shieldedChange closures canReceive k src = [] then s.transparentChange hasMemo src
    else s.shieldedChange closures canReceive k src
  | .requireTransparentChange => s.transparentChange hasMemo src

/-- The change outputs with the policy `shieldChange`: the shielded change. -/
theorem changeOutputs_of_shieldChange (hp : s.policy = .shieldChange) :
    s.changeOutputs hasMemo closures canReceive k src =
      s.shieldedChange closures canReceive k src := by
  rw [changeOutputs, hp]

/-- The change outputs with the policy `transparentChangeAllowed`: the shielded change, and the
transparent change output when there is no shielded change. -/
theorem changeOutputs_of_transparentChangeAllowed (hp : s.policy = .transparentChangeAllowed) :
    s.changeOutputs hasMemo closures canReceive k src =
      if s.shieldedChange closures canReceive k src = [] then s.transparentChange hasMemo src
      else s.shieldedChange closures canReceive k src := by
  rw [changeOutputs, hp]

/-- The change outputs with the policy `requireTransparentChange`: the transparent change output.
There is none with a change memo, with a source class with coinbase outputs, and when the account
has no transparent change output for the transaction. -/
theorem changeOutputs_of_requireTransparentChange (hp : s.policy = .requireTransparentChange) :
    s.changeOutputs hasMemo closures canReceive k src = s.transparentChange hasMemo src := by
  rw [changeOutputs, hp]

/-- The change outputs when a source class holds coinbase outputs or the caller gave a change memo,
with a policy other than `requireTransparentChange`: the shielded change. -/
theorem changeOutputs_of_coinbase_or_memo (hp : s.policy ≠ .requireTransparentChange)
    (h : src.coinbase = true ∨ hasMemo = true) :
    s.changeOutputs hasMemo closures canReceive k src =
      s.shieldedChange closures canReceive k src := by
  unfold changeOutputs
  split
  next => rfl
  next =>
    split
    next hnil => rw [transparentChange_of_coinbase_or_memo h, hnil]
    next => rfl
  next hreq => exact absurd hreq hp

/-- The list of change modes that a change strategy of the wallet lists for a payment when it is
asked for one change output, most preferred first. The argument `s` is the change strategy,
`startsWithoutChange` is `true` when the list starts with a change mode without a change output,
`hasMemo` is `true` when the caller gave a change memo, `closures` is the closure states,
`canReceive` is the set of the value pools in which the account can receive change, `k` is the kind
of the attempt, and `src` is the source summary. The list has one change mode for each element of
`changeOutputs`, in the order of `changeOutputs`. A change mode without a change output comes before
them exactly when `startsWithoutChange` is `true`. So the list is then never empty. When
`startsWithoutChange` is `false`, the list is empty exactly when `changeOutputs` is empty.

The successor of a change mode without a change output is the first element of `changeOutputs`, and
it has none when `changeOutputs` is empty (`baseListOf`). -/
def modes (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) : List ChangeMode :=
  baseListOf startsWithoutChange (s.changeOutputs hasMemo closures canReceive k src)

end ChangeStrategy

/-! ## The fixed context with the lists of a change strategy -/

namespace SearchContext

/-- The fixed context with the lists of a change strategy. The argument `sc` is the fixed context,
and `s` is the change strategy. In the result, the change modes that the change strategy lists for
the kind `k` and the source summary `src` are
`s.modes (!sc.settings.hasMemo) sc.settings.hasMemo sc.closures sc.canReceiveChange k src`: the list
starts with a change mode without a change output exactly when the caller gave no change memo. The
value `requiresTransparentChange` of the result is `true` exactly when the policy of `s` is
`requireTransparentChange`. Every other value of the result is that of `sc`. -/
def withStrategy (sc : SearchContext) (s : ChangeStrategy) : SearchContext :=
  { sc with
    listedModes := s.modes (startsWithoutChange := !sc.settings.hasMemo) sc.settings.hasMemo
      sc.closures sc.canReceiveChange
    requiresTransparentChange := decide (s.policy = .requireTransparentChange) }

/-- The lists of a change strategy do not depend on the dust action. For the fixed context `sc`, the
change strategy `s` and the dust action `action`, the fixed context
`(sc.withDustAction action).withStrategy s` is `(sc.withStrategy s).withDustAction action`. -/
theorem withStrategy_withDustAction (sc : SearchContext) (s : ChangeStrategy)
    (action : DustAction) :
    (sc.withDustAction action).withStrategy s = (sc.withStrategy s).withDustAction action :=
  rfl

/-- With the policy `requireTransparentChange`, no class with coinbase outputs is a source class of
the payment. Let the policy of the change strategy `s` be `requireTransparentChange`, and let the
transparent input class `t` have coinbase outputs. Then `t` is no source class of the request of
`sc.withStrategy s`, also when the spend policy permits `t`. -/
theorem isSourceClass_eq_false_of_requireTransparentChange (sc : SearchContext) {s : ChangeStrategy}
    (hp : s.policy = .requireTransparentChange) {t : TransparentClass}
    (hcoinbase : t.coinbase = true) : (sc.withStrategy s).isSourceClass t = false :=
  Bool.eq_false_iff.mpr fun h =>
    absurd hp (of_decide_eq_false (((isSourceClass_eq_true_iff _ t).mp h).2 hcoinbase).2)

end SearchContext

end InputSelection
