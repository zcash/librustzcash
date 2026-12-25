import InputSelection.SearchContext

/-!
# The change strategies of the wallet and their lists of change modes

This module defines the policy of a change strategy for transparent change
(`TransparentChangePolicy`), a change strategy of the wallet (`ChangeStrategy`), and the list of
change modes that it lists for a payment when it is asked for one change output
(`ChangeStrategy.modes`). The list is a function of the change strategy, whether the caller gave a
change memo, the closure states, the value pools in which the account can receive change, the
payouts, the kind of the attempt and the source summary.

The parts of the list are:

* the value pools of the shielded change, most preferred first (`ChangeStrategy.changePools`), with
  one shielded change output in each (`ChangeStrategy.shieldedChange`). For a transaction with a
  source value pool, they depend on the kind of the attempt. Without a source value pool, the
  fallback value pool comes first;
* the transparent change output, when the account has one (`ChangeStrategy.transparentChange?`). It
  is a post-quantum change output when a source class holds post-quantum outputs.

The definition of the list has six cases, in this order. The list is that of the first case whose
condition holds, and the module has one theorem for each case:

* a source class holds coinbase outputs (`ChangeStrategy.modes_of_coinbase`);
* a value pool is a source value pool, or the caller gave a change memo
  (`ChangeStrategy.modes_of_source_or_memo`);
* the policy is `transparentChangeFromTransparentInputs`
  (`ChangeStrategy.modes_of_fromTransparentInputs`);
* the policy is `transparentChangeAllowed`, and no payment in a value pool is worth more than 0
  (`ChangeStrategy.modes_of_allowed`);
* the policy is `shieldChange`, and no payment in a value pool is worth more than 0
  (`ChangeStrategy.modes_of_noShieldedValue`);
* some payment in a value pool is worth more than 0 (`ChangeStrategy.modes_of_shieldedValue`).

The module also defines the fixed context of a search with the lists of a change strategy
(`SearchContext.withStrategy`). These lists do not depend on the dust action
(`SearchContext.withStrategy_withDustAction`).

The list has no value pool in which the account cannot receive change, and no transparent change
output without a receiver of the account or without a known input size. The successor of a change
mode without a change output is the change mode after it in the list.

No definition or theorem of this module names a particular value pool or a kind of transparent
output.
-/

namespace InputSelection

/-! ## Change strategies -/

/-- The policy of a change strategy for the change of a transaction without a source value pool. The
values are those of the type `TransparentChangePolicy` of `zcash_client_backend::fees`. The policy
has no effect when the caller gave a change memo, and when a source class holds coinbase outputs. -/
inductive TransparentChangePolicy where
  /-- The value `ShieldChange`: the change goes to a value pool. -/
  | shieldChange
  /-- The value `TransparentChangeAllowed`: the change is transparent when no payment in a value
  pool is worth more than 0, and goes to a value pool otherwise. -/
  | transparentChangeAllowed
  /-- The value `TransparentChangeFromTransparentInputs`: the change is transparent, also with a
  payment in a value pool. -/
  | transparentChangeFromTransparentInputs
  deriving DecidableEq, Repr

/-- A change strategy of the wallet for a payment, as far as its list of change modes depends on it:
its settings, and the transparent change outputs of the account. The trait `ChangeStrategy` of
`zcash_client_backend` is another item with this name. The change strategies of that crate also have
a fee rule, a dust policy and a change memo. This structure has none of them. In the model, they are
values of the fixed context (`SearchContext`), and the list does not depend on the first two. The
structure does not hold whether the caller gave a change memo, the closure states, the payouts and
the value pools in which the account can receive change. They are arguments of the list of change
modes (`ChangeStrategy.modes`). A transparent change output cannot carry a memo.

The two fields for a transparent change output are inputs of the model. The wallet sets them from
the receivers of the account and from the input sizes that it knows. The model has no relation
between them: the first can have an output of any kind, also a post-quantum one, when the second is
`none`. -/
structure ChangeStrategy where
  /-- The policy for the change of a transaction without a source value pool. -/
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

variable {s : ChangeStrategy} {closures : PoolClosures} {canReceive : PoolSet} {po : Payouts}
  {k : AttemptKind} {hasMemo : Bool} {src : SourceSummary}

/-! ## The value pools of the shielded change -/

/-- The value pools of the shielded change of a transaction whose attempt has the kind `general`,
without regard to a fallback value pool. The argument `closures` is the closure states, `canReceive`
is the set of the value pools in which the account can receive change, and `U` is the set of the
source value pools. The result holds the open value pools of `canReceive`, in the reverse of the
pool order. If there is none, the result holds the source value pools of `canReceive` in the first
stage of closure, in the reverse of the pool order. -/
def generalPools (closures : PoolClosures) (canReceive U : PoolSet) : List Pool :=
  if closures.poolsIn .notClosed canReceive = [] then
    closures.poolsIn .firstStage fun x => U x && canReceive x
  else closures.poolsIn .notClosed canReceive

/-- When the account can receive change in some open value pool, `generalPools` holds the open value
pools in which the account can receive change. -/
theorem generalPools_of_open (h : closures.poolsIn .notClosed canReceive ≠ []) (U : PoolSet) :
    generalPools closures canReceive U = closures.poolsIn .notClosed canReceive :=
  ite_eq_right h

/-- When the account can receive change in no open value pool, `generalPools` holds the source value
pools in the first stage of closure in which the account can receive change. -/
theorem generalPools_of_no_open (h : closures.poolsIn .notClosed canReceive = []) (U : PoolSet) :
    generalPools closures canReceive U =
      closures.poolsIn .firstStage fun x => U x && canReceive x :=
  ite_eq_left h

/-- The value pools of the shielded change, most preferred first. The argument `s` is the change
strategy, `closures` is the closure states, `canReceive` is the set of the value pools in which the
account can receive change, `k` is the kind of the attempt, and `U` is the set of the source value
pools.

* With a source value pool and the kind `paymentPool`, the result holds the source value pools in
  which the account can receive change. If there is none, the result is that for the kind
  `general`.
* With a source value pool and the kind `general`, the result is `generalPools`.
* Without a source value pool, the result is `generalPools` with the fallback value pool
  `s.fallbackPool` moved to the front, when `generalPools` holds it. The result is then the same for
  both kinds of attempt. -/
def changePools (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (U : PoolSet) : List Pool :=
  if ∃ x, U x = true then
    if k = .paymentPool ∧ U.members.filter canReceive ≠ [] then U.members.filter canReceive
    else generalPools closures canReceive U
  else if s.fallbackPool ∈ generalPools closures canReceive U then
    s.fallbackPool :: (generalPools closures canReceive U).erase s.fallbackPool
  else generalPools closures canReceive U

/-- With a source value pool, the kind `paymentPool`, and a source value pool in which the account
can receive change, `changePools` holds the source value pools in which the account can receive
change. -/
theorem changePools_paymentPool {U : PoolSet} (hU : ∃ x, U x = true)
    (h : U.members.filter canReceive ≠ []) :
    s.changePools closures canReceive .paymentPool U = U.members.filter canReceive := by
  rw [changePools, ite_eq_left hU, ite_eq_left ⟨rfl, h⟩]

/-- With a source value pool, `changePools` is `generalPools` when the attempt has the kind
`general`, and when the account can receive change in no source value pool. -/
theorem changePools_general {U : PoolSet} (hU : ∃ x, U x = true)
    (h : k = .general ∨ U.members.filter canReceive = []) :
    s.changePools closures canReceive k U = generalPools closures canReceive U := by
  have hn : ¬ (k = .paymentPool ∧ U.members.filter canReceive ≠ []) := fun ⟨hk, hne⟩ => by
    rcases h with h | h
    · rw [hk] at h
      nomatch h
    · exact hne h
  rw [changePools, ite_eq_left hU, ite_eq_right hn]

/-- Without a source value pool, `changePools` is `generalPools` with the fallback value pool moved
to the front, when `generalPools` holds the fallback value pool. -/
theorem changePools_of_fallback {U : PoolSet} (hU : ∀ x, U x = false)
    (h : s.fallbackPool ∈ generalPools closures canReceive U) :
    s.changePools closures canReceive k U =
      s.fallbackPool :: (generalPools closures canReceive U).erase s.fallbackPool := by
  rw [changePools, ite_eq_right fun ⟨x, hx⟩ => Bool.eq_false_iff.mp (hU x) hx, ite_eq_left h]

/-- Without a source value pool, `changePools` is `generalPools` when `generalPools` does not hold
the fallback value pool. -/
theorem changePools_of_no_fallback {U : PoolSet} (hU : ∀ x, U x = false)
    (h : s.fallbackPool ∉ generalPools closures canReceive U) :
    s.changePools closures canReceive k U = generalPools closures canReceive U := by
  rw [changePools, ite_eq_right fun ⟨x, hx⟩ => Bool.eq_false_iff.mp (hU x) hx, ite_eq_right h]

/-! ## The change modes with one change output -/

/-- The change modes with one shielded change output that the change strategy can list, most
preferred first: one for each value pool of `changePools`, in its order. The argument `s` is the
change strategy, `closures` is the closure states, `canReceive` is the set of the value pools in
which the account can receive change, `k` is the kind of the attempt, and `src` is the source
summary. -/
def shieldedChange (s : ChangeStrategy) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) : List Successor :=
  (s.changePools closures canReceive k src.pools).map .shielded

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

/-- The change mode with the transparent change output of a transaction, as a list with at most one
element. The argument `s` is the change strategy, and `src` is the source summary. The result has
the output of `s.transparentChange? src`, and is empty when that value is `none`. -/
def transparentChange (s : ChangeStrategy) (src : SourceSummary) : List Successor :=
  (s.transparentChange? src).toList.map .transparent

/-! ## The list of change modes -/

/-- The list of change modes that a change strategy of the wallet lists for a payment when it is
asked for one change output, most preferred first. The argument `s` is the change strategy,
`hasMemo` is `true` when the caller gave a change memo, `closures` is the closure states,
`canReceive` is the set of the value pools in which the account can receive change, `po` is the
payouts, `k` is the kind of the attempt, and `src` is the source summary. The list is that of the
first of these cases whose condition holds.

* A source class holds coinbase outputs. The list has the change modes of `shieldedChange`. When
  the caller gave no change memo and no value pool is a source value pool, a change mode without a
  change output comes before them.
* A value pool is a source value pool, or the caller gave a change memo. The list has the change
  modes of `shieldedChange`. When `shieldedChange` is empty, a value pool is a source value pool and
  the caller gave no change memo, the list has the transparent change output instead.
* The policy is `transparentChangeFromTransparentInputs`. The list has a change mode without a
  change output, and then the transparent change output.
* The policy is `transparentChangeAllowed`, and no payment in a value pool is worth more than 0. The
  list has a change mode without a change output, and then the transparent change output.
* No payment in a value pool is worth more than 0. The list has a change mode without a change
  output, and then the change modes of `shieldedChange`.
* In every other case, the list has the change modes of `shieldedChange`.

The transparent change output is that of `transparentChange`, and the list has none when
`transparentChange` is empty. The successor of a change mode without a change output is the change
mode after it in the list, and it has none when it is alone (`baseListOf`). -/
def modes (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures) (canReceive : PoolSet)
    (po : Payouts) (k : AttemptKind) (src : SourceSummary) : List ChangeMode :=
  if src.coinbase = true then
    baseListOf (!hasMemo && !decide (∃ x, src.pools x = true))
      (s.shieldedChange closures canReceive k src)
  else if (∃ x, src.pools x = true) ∨ hasMemo = true then
    baseListOf false
      (if s.shieldedChange closures canReceive k src = [] ∧ (∃ x, src.pools x = true) ∧
          hasMemo = false then s.transparentChange src
        else s.shieldedChange closures canReceive k src)
  else if s.policy = .transparentChangeFromTransparentInputs then
    baseListOf true (s.transparentChange src)
  else if s.policy = .transparentChangeAllowed ∧ po.NoShieldedValue then
    baseListOf true (s.transparentChange src)
  else if po.NoShieldedValue then
    baseListOf true (s.shieldedChange closures canReceive k src)
  else baseListOf false (s.shieldedChange closures canReceive k src)

/-- The list when a source class holds coinbase outputs: the change modes of `shieldedChange`. A
change mode without a change output comes before them exactly when the caller gave no change memo
and no value pool is a source value pool. -/
theorem modes_of_coinbase (hcb : src.coinbase = true) :
    s.modes hasMemo closures canReceive po k src =
      baseListOf (!hasMemo && !decide (∃ x, src.pools x = true))
        (s.shieldedChange closures canReceive k src) :=
  ite_eq_left hcb

/-- The list when no source class holds coinbase outputs, and a value pool is a source value pool or
the caller gave a change memo: the change modes of `shieldedChange`, or the transparent change
output when `shieldedChange` is empty, a value pool is a source value pool and the caller gave no
change memo. -/
theorem modes_of_source_or_memo (hcb : src.coinbase = false)
    (h : (∃ x, src.pools x = true) ∨ hasMemo = true) :
    s.modes hasMemo closures canReceive po k src =
      baseListOf false
        (if s.shieldedChange closures canReceive k src = [] ∧ (∃ x, src.pools x = true) ∧
            hasMemo = false then s.transparentChange src
          else s.shieldedChange closures canReceive k src) := by
  rw [modes, ite_eq_right (Bool.eq_false_iff.mp hcb), ite_eq_left h]

/-- The list when no source class holds coinbase outputs, no value pool is a source value pool, and
the caller gave no change memo: its value depends on the policy and the payments in the value
pools. -/
theorem modes_of_no_source (hcb : src.coinbase = false) (hU : ∀ x, src.pools x = false)
    (hmemo : hasMemo = false) :
    s.modes hasMemo closures canReceive po k src =
      if s.policy = .transparentChangeFromTransparentInputs then
        baseListOf true (s.transparentChange src)
      else if s.policy = .transparentChangeAllowed ∧ po.NoShieldedValue then
        baseListOf true (s.transparentChange src)
      else if po.NoShieldedValue then
        baseListOf true (s.shieldedChange closures canReceive k src)
      else baseListOf false (s.shieldedChange closures canReceive k src) := by
  have hn : ¬ ((∃ x, src.pools x = true) ∨ hasMemo = true) := fun h => by
    rcases h with ⟨x, hx⟩ | h
    · exact Bool.eq_false_iff.mp (hU x) hx
    · exact Bool.eq_false_iff.mp hmemo h
  rw [modes, ite_eq_right (Bool.eq_false_iff.mp hcb), ite_eq_right hn]

/-- The list when no source class holds coinbase outputs, no value pool is a source value pool, the
caller gave no change memo, and the policy is `transparentChangeFromTransparentInputs`: a change
mode without a change output, and then the transparent change output. The payouts do not enter the
list. -/
theorem modes_of_fromTransparentInputs (hcb : src.coinbase = false)
    (hU : ∀ x, src.pools x = false) (hmemo : hasMemo = false)
    (hp : s.policy = .transparentChangeFromTransparentInputs) :
    s.modes hasMemo closures canReceive po k src = baseListOf true (s.transparentChange src) := by
  rw [modes_of_no_source hcb hU hmemo, ite_eq_left hp]

/-- The list when no source class holds coinbase outputs, no value pool is a source value pool, the
caller gave no change memo, the policy is `transparentChangeAllowed`, and no payment in a value pool
is worth more than 0: a change mode without a change output, and then the transparent change
output. -/
theorem modes_of_allowed (hcb : src.coinbase = false) (hU : ∀ x, src.pools x = false)
    (hmemo : hasMemo = false) (hp : s.policy = .transparentChangeAllowed)
    (hpo : po.NoShieldedValue) :
    s.modes hasMemo closures canReceive po k src = baseListOf true (s.transparentChange src) := by
  rw [modes_of_no_source hcb hU hmemo, ite_eq_right (by rw [hp]; decide), ite_eq_left ⟨hp, hpo⟩]

/-- The list when no source class holds coinbase outputs, no value pool is a source value pool, the
caller gave no change memo, the policy is `shieldChange`, and no payment in a value pool is worth
more than 0: a change mode without a change output, and then the change modes of `shieldedChange`.
-/
theorem modes_of_noShieldedValue (hcb : src.coinbase = false) (hU : ∀ x, src.pools x = false)
    (hmemo : hasMemo = false) (hp : s.policy = .shieldChange) (hpo : po.NoShieldedValue) :
    s.modes hasMemo closures canReceive po k src =
      baseListOf true (s.shieldedChange closures canReceive k src) := by
  rw [modes_of_no_source hcb hU hmemo, ite_eq_right (by rw [hp]; decide),
    ite_eq_right (fun h => by rw [hp] at h; nomatch h.1), ite_eq_left hpo]

/-- The list when no source class holds coinbase outputs, no value pool is a source value pool, the
caller gave no change memo, the policy is not `transparentChangeFromTransparentInputs`, and some
payment in a value pool is worth more than 0: the change modes of `shieldedChange` alone. -/
theorem modes_of_shieldedValue (hcb : src.coinbase = false) (hU : ∀ x, src.pools x = false)
    (hmemo : hasMemo = false) (hp : s.policy ≠ .transparentChangeFromTransparentInputs)
    (hpo : ¬ po.NoShieldedValue) :
    s.modes hasMemo closures canReceive po k src =
      baseListOf false (s.shieldedChange closures canReceive k src) := by
  rw [modes_of_no_source hcb hU hmemo, ite_eq_right hp, ite_eq_right fun h => hpo h.2,
    ite_eq_right hpo]

end ChangeStrategy

/-! ## The fixed context with the lists of a change strategy -/

namespace SearchContext

/-- The fixed context with the lists of a change strategy. The argument `sc` is the fixed context,
and `s` is the change strategy. In the result, the change modes that the change strategy lists for
the kind `k` and the source summary `src` are
`s.modes sc.settings.hasMemo sc.closures sc.canReceiveChange sc.payouts k src`. Every other value of
the result is that of `sc`. -/
def withStrategy (sc : SearchContext) (s : ChangeStrategy) : SearchContext :=
  { sc with listedModes := s.modes sc.settings.hasMemo sc.closures sc.canReceiveChange sc.payouts }

/-- The lists of a change strategy do not depend on the dust action. For the fixed context `sc`, the
change strategy `s` and the dust action `action`, the fixed context
`(sc.withDustAction action).withStrategy s` is `(sc.withStrategy s).withDustAction action`. -/
theorem withStrategy_withDustAction (sc : SearchContext) (s : ChangeStrategy)
    (action : DustAction) :
    (sc.withDustAction action).withStrategy s = (sc.withStrategy s).withDustAction action :=
  rfl

end SearchContext

end InputSelection
