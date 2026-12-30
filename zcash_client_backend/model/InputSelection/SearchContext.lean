import InputSelection.AgreeingLists
import InputSelection.BaseList
import InputSelection.TransparentSources
import InputSelection.ClassFloor

/-!
# The fixed context of a search and the rule context of an attempt

This module defines the kind of an attempt (`AttemptKind`), the note selection of the spend policy
of the caller (`NoteSelection`), the fixed context of a search (`SearchContext`), the context of
rules V0 to V3 for the attempts of each kind (`SearchContext.ruleContext`), the cap of each value
pool (`SearchContext.cap`), the value pools of the request (`SearchContext.requestPools`), the value
pools for which the wallet makes queries (`SearchContext.queried`), the transparent source classes
of a request (`SearchContext.isSourceClass`), the parameters of the call of a search
(`SearchContext.params`), and the facts about the fixed context that the wallet guarantees
(`SearchContext.Guarantees`).

A search is the work of the wallet for one request: one call to storage, and the attempts that the
wallet makes with the lists of that call. The fixed context holds the inputs of a search that the
search does not change. Every attempt of a search shares them.

The module holds these theorems:

* the rule context of an attempt has the fixed context as its closure states, payouts, settings
  of rule V1, usable value pools, value pools in which the account can receive change, and change
  modes for the kind of the attempt (`SearchContext.ruleContext_closures` and the lemmas after
  it), and it has the mode fee under the fee rule of the fixed context
  (`SearchContext.ruleContext_hasModeFee`); the mode fee does not depend on the kind of the attempt
  (`SearchContext.modeFeeUnder_ruleContext`);
* the parameters of the call hold the floor of the fee rule (`SearchContext.params_floor`), the
  cap of each value pool for the closure states of every rule context of the search
  (`SearchContext.params_cap`), the value pools with queries and the policy for locked notes of
  the fixed context (`SearchContext.params_queried`, `SearchContext.params_policy`);
* the value pools of the request are the permitted value pools when the request names no ephemeral
  receiver (`SearchContext.requestPools_of_no_ephemeral`), and no value pool otherwise
  (`SearchContext.requestPools_eq_true_iff`, `SearchContext.requestPools_of_ephemeral`);
* a value pool has queries exactly when it is usable, is a value pool of the request and has a cap
  of at least 1 (`SearchContext.queried_eq_true_iff`); the transparent source classes are the
  permitted transparent input classes, without the classes with coinbase outputs when the payouts
  have a transparent output or the policy for transparent change is `requireTransparentChange`
  (`SearchContext.isSourceClass_eq_true_iff`): by a consensus rule, a transaction that spends a
  coinbase output has no transparent output;
* the fixed context with another dust action (`SearchContext.withDustAction`) has the rule
  contexts of the fixed context with that dust action (`SearchContext.ruleContext_withDustAction`),
  the same parameters of the call (`SearchContext.params_withDustAction`), and the guarantees when
  the fixed context has them (`SearchContext.Guarantees.withDustAction`);
* the fixed context with or without a change memo (`SearchContext.withMemo`) is the fixed context
  itself when the value for the change memo is the same (`SearchContext.withMemo_eq_self`).

The fixed context with other permitted value pools is `SearchContext.withPermitted`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The kind of an attempt -/

/-- The kind of an attempt. The value `paymentPool` is the attempt in the value pool of the
payments: its only source value pool is the value pool that holds every payment of the request.
The value `general` is every other attempt. The change modes that the change strategy lists
depend on the kind (`SearchContext.listedModes`). -/
inductive AttemptKind where
  /-- The attempt in the value pool of the payments. -/
  | paymentPool
  /-- Every other attempt. -/
  | general
  deriving DecidableEq, Repr

/-! ## The note selection of the spend policy -/

/-- The note selection of the spend policy of the caller. The value `accumulate` is the value
`Accumulate` of the type `NoteSelection` of `zcash_client_backend`. The value `preferFewest` has no
counterpart in that type. The source value pools of an attempt are in the pool order, and the last
of them is the last value pool. Under `accumulate`, the wallet generates two kinds of candidates in
an attempt. It first generates the candidates whose notes in the last value pool are the first notes
of its list by age. It then generates the candidates whose notes there are the first notes of
its list by value. Under `preferFewest`, the wallet generates only the candidates of the
second kind. -/
inductive NoteSelection where
  /-- Both kinds of candidates, the kind by age first. The value `Accumulate` of the type
  `NoteSelection` of `zcash_client_backend`. -/
  | accumulate
  /-- Only the candidates of the kind by value. The type `NoteSelection` of `zcash_client_backend`
  has no such value. -/
  | preferFewest
  deriving DecidableEq, Repr

/-! ## The fixed context of a search -/

/-- The fixed context of a search: the inputs of a search that the search does not change, for all
its attempts. The structure holds the closure states, the payouts, the settings of rule V1, the
usable value pools, the value pools in which the account can receive change, the value pools that
the spend policy of the caller permits as sources, the transparent sources that the request names,
the policy for locked notes, the note selection of the spend policy, the layout context, the fee
rule, the limits, the change modes that the change strategy lists, and whether the policy of the
change strategy of a payment is `requireTransparentChange`. -/
structure SearchContext where
  /-- For each value pool, the closure state at the target height: the stricter of the state
  that the caller supplies and the state under the consensus rules. -/
  closures : PoolClosures
  /-- The payouts of the request, with the ZIP 233 amount. -/
  payouts : Payouts
  /-- The settings of rule V1. -/
  settings : ChangeSettings
  /-- The usable value pools: the value pools whose closure state is not "not active", whose
  bundle a transaction of the version that the wallet creates can have, for which storage can
  compute an anchor at the anchor height, and for which the wallet can build a bundle in the form
  that applies under its closure state. -/
  usable : PoolSet
  /-- The value pools in which the account can receive change: the usable value pools for which
  the account has a receiver, and that are not in the second stage of closure. -/
  canReceiveChange : PoolSet
  /-- The permitted value pools: the value pools that the spend policy of the caller permits as
  sources. A request that names an ephemeral receiver has no value pool as a source, also when the
  spend policy permits one (`SearchContext.requestPools`). -/
  permitted : PoolSet
  /-- The transparent sources that the request names. They enter the checks of the request
  (`SearchContext.NotOnlyCoinbase`, `SearchContext.EphemeralAlone`), the value pools of the request
  (`SearchContext.requestPools`), the parameters of the call and the sets of transparent outputs of
  the search (`SearchContext.isSourceClass`). -/
  transparentSources : TransparentSources
  /-- The policy of the caller for locked notes. -/
  policy : LockedInputPolicy
  /-- The note selection of the spend policy of the caller. -/
  noteSelection : NoteSelection
  /-- The layout context. -/
  layout : LayoutContext
  /-- The fee rule of the change strategy. -/
  feeRule : FeeRule
  /-- The limits that the wallet applies. -/
  limits : Limits
  /-- For the kind of an attempt and a source summary (`SourceSummary`), the change modes that the
  change strategy lists when it is asked for one change output (the split policy
  `SplitPolicy::single_output()` of `zcash_client_backend::fees`), most preferred first. -/
  listedModes : AttemptKind → SourceSummary → List ChangeMode
  /-- Whether the caller chose the policy `requireTransparentChange` for the change strategy of a
  payment. The value is that of the policy, and not a fact about the transaction: with another
  policy it is `false`, also when the account has no receiver for shielded change.
  `SearchContext.withStrategy` sets it. With the value `true`, no transparent input class with
  coinbase outputs is a source class (`SearchContext.isSourceClass`), and coinbase outputs alone are
  no sources of the request (`SearchContext.NotOnlyCoinbase`). The wallet then also makes no sweep
  (`SearchContext.sweepPlan?`). Only a payment depends on the value
  (`AllFundsRequest.contextWith_requiresTransparentChange`). -/
  requiresTransparentChange : Bool := false

namespace SearchContext

/-! ## The change modes for the notes of a set of value pools -/

/-- The change modes that the change strategy lists for the notes of a set of value pools. The
argument `sc` is the fixed context, `k` is the kind of the attempt, and `U` is the set of the source
value pools. The result is `sc.listedModes k (.ofPools U)`: the list for a transaction that spends
notes of each value pool of `U` and no transparent output. -/
def changeModes (sc : SearchContext) (k : AttemptKind) (U : PoolSet) : List ChangeMode :=
  sc.listedModes k (.ofPools U)

/-! ## The rule context of an attempt -/

/-- The context of rules V0 to V3 for the attempts of one kind. The argument `sc` is the fixed
context, and `k` is the kind of the attempt. The result has the closure states, the payouts, the
settings of rule V1, the usable value pools and the value pools in which the account can receive
change of `sc`, the change modes `sc.listedModes k`, and the mode fee under the fee rule
`sc.feeRule` for the layout context `sc.layout` (`RuleContext.withModeFee`). The mode fee 0 of
the context before `withModeFee` does not enter the result. -/
def ruleContext (sc : SearchContext) (k : AttemptKind) : RuleContext :=
  RuleContext.withModeFee
    { closures := sc.closures
      payouts := sc.payouts
      settings := sc.settings
      usable := sc.usable
      canReceiveChange := sc.canReceiveChange
      modeFee := fun _ _ => 0
      changeModes := sc.listedModes k }
    sc.layout sc.feeRule

/-- The closure states of the rule context of an attempt are those of the fixed context. -/
theorem ruleContext_closures (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).closures = sc.closures :=
  rfl

/-- The payouts of the rule context of an attempt are those of the fixed context. -/
theorem ruleContext_payouts (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).payouts = sc.payouts :=
  rfl

/-- The settings of rule V1 of the rule context of an attempt are those of the fixed context. -/
theorem ruleContext_settings (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).settings = sc.settings :=
  rfl

/-- The usable value pools of the rule context of an attempt are those of the fixed context. -/
theorem ruleContext_usable (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).usable = sc.usable :=
  rfl

/-- The value pools in which the account can receive change are the same in the rule context of
an attempt as in the fixed context. -/
theorem ruleContext_canReceiveChange (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).canReceiveChange = sc.canReceiveChange :=
  rfl

/-- The change modes of the rule context of an attempt of the kind `k` are `sc.listedModes k`. -/
theorem ruleContext_changeModes (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).changeModes = sc.listedModes k :=
  rfl

/-- The rule context of an attempt has the mode fee under the fee rule of the fixed context, for
the layout context of the fixed context. -/
theorem ruleContext_hasModeFee (sc : SearchContext) (k : AttemptKind) :
    (sc.ruleContext k).HasModeFee sc.layout sc.feeRule :=
  RuleContext.withModeFee_hasModeFee _ _ _

/-- The mode fee does not depend on the kind of the attempt: the rule contexts of the kinds `k` and
`k'` give the same mode fee under the fee rule of the fixed context, for every change mode and all
spend counts. -/
theorem modeFeeUnder_ruleContext (sc : SearchContext) (k k' : AttemptKind) :
    sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext k) =
      sc.layout.modeFeeUnder sc.feeRule (sc.ruleContext k') :=
  rfl

/-! ## The fixed context with another dust action -/

/-- The fixed context with another dust action. The argument `sc` is the fixed context, and
`action` is the dust action. The result has the dust action `action`, and every other value of
`sc`. -/
def withDustAction (sc : SearchContext) (action : DustAction) : SearchContext :=
  { sc with settings := sc.settings.withDustAction action }

/-- The rule context of each kind of attempt for `sc.withDustAction action` is the rule context of
`sc` with the dust action `action`. -/
theorem ruleContext_withDustAction (sc : SearchContext) (action : DustAction)
    (k : AttemptKind) :
    (sc.withDustAction action).ruleContext k = (sc.ruleContext k).withDustAction action := by
  rw [ruleContext, ruleContext, RuleContext.withModeFee_withDustAction]
  rfl

/-! ## The fixed context with or without a change memo -/

/-- The fixed context with or without a change memo. The argument `sc` is the fixed context, and
`hasMemo` is `true` when the caller gave a change memo. The result has the settings
`sc.settings.withMemo hasMemo`, and every other value of `sc`.

The lists of change modes stay those of `sc`, although the list of a change strategy depends on the
change memo. To get the lists of the change strategy `s` for the value `hasMemo`, apply
`withMemo` before `SearchContext.withStrategy`: `(sc.withMemo hasMemo).withStrategy s`. In
`(sc.withStrategy s).withMemo hasMemo`, the lists are those for `sc.settings.hasMemo`. -/
def withMemo (sc : SearchContext) (hasMemo : Bool) : SearchContext :=
  { sc with settings := sc.settings.withMemo hasMemo }

/-- A fixed context stays the same with its own value for the change memo. If
`sc.settings.hasMemo = hasMemo`, then `sc.withMemo hasMemo = sc`. -/
theorem withMemo_eq_self {sc : SearchContext} {hasMemo : Bool} (h : sc.settings.hasMemo = hasMemo) :
    sc.withMemo hasMemo = sc := by
  unfold withMemo ChangeSettings.withMemo
  rw [← h]

/-! ## The value pools of the request -/

/-- The value pools of the request: the value pools that the request can have as sources, whether or
not they are usable. The argument `sc` is the fixed context, and `x` is the value pool. The result
is `true` when the request names no ephemeral receiver and the spend policy of the caller permits
`x`. A request that names an ephemeral receiver has no value pool as a source, whatever the spend
policy permits. Such a request can still have a payment in a value pool, and shielded change. -/
def requestPools (sc : SearchContext) : PoolSet :=
  fun x => decide (sc.transparentSources.ephemeralReceivers = 0) && sc.permitted x

/-- The value pool `x` is a value pool of the request exactly when the request names no ephemeral
receiver and the spend policy of the caller permits `x`. -/
theorem requestPools_eq_true_iff (sc : SearchContext) (x : Pool) :
    sc.requestPools x = true ↔
      sc.transparentSources.ephemeralReceivers = 0 ∧ sc.permitted x = true := by
  rw [requestPools, Bool.and_eq_true, decide_eq_true_iff]

/-- When the request names no ephemeral receiver, the value pools of the request are the permitted
value pools. -/
theorem requestPools_of_no_ephemeral {sc : SearchContext}
    (h : sc.transparentSources.ephemeralReceivers = 0) : sc.requestPools = sc.permitted :=
  funext fun x => by rw [requestPools, decide_eq_true h, Bool.true_and]

/-- When the request names an ephemeral receiver, no value pool is a value pool of the request. -/
theorem requestPools_of_ephemeral {sc : SearchContext}
    (h : 1 ≤ sc.transparentSources.ephemeralReceivers) (x : Pool) : sc.requestPools x = false :=
  Bool.eq_false_iff.mpr fun hx => Nat.ne_of_gt h ((sc.requestPools_eq_true_iff x).mp hx).1

/-- The fixed context with other permitted value pools. The argument `sc` is the fixed context, and
`pools` is the value pools that the spend policy of the caller permits. Every other value is that of
`sc`. -/
def withPermitted (sc : SearchContext) (pools : PoolSet) : SearchContext :=
  { sc with permitted := pools }

/-! ## The value pools with queries and the parameters of the call -/

/-- The cap of each value pool. The argument `sc` is the fixed context. The result is
`sc.limits.cap sc.layout sc.closures`. -/
def cap (sc : SearchContext) : Pool → Nat :=
  sc.limits.cap sc.layout sc.closures

/-- The value pools with queries: the value pools for which the wallet makes queries in the call
of a search. The argument `sc` is the fixed context. The value pool `x` is in the result when `x`
is usable, `x` is a value pool of the request, and the cap of `x` is at least 1. -/
def queried (sc : SearchContext) : PoolSet :=
  fun x => sc.usable x && sc.requestPools x && decide (1 ≤ sc.cap x)

/-- A value pool has queries exactly when it is usable, it is a value pool of the request, and its
cap is at least 1. -/
theorem queried_eq_true_iff (sc : SearchContext) (x : Pool) :
    sc.queried x = true ↔ sc.usable x = true ∧ sc.requestPools x = true ∧ 1 ≤ sc.cap x := by
  rw [queried, Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_iff, and_assoc]

/-- Whether a transparent input class is a source class of the request. The argument `sc` is the
fixed context, and `t` is the class. The result is `true` when the spend policy of the caller
permits `t`, and `t` has no coinbase outputs or two facts hold: the payouts have no transparent
output, and `sc.requiresTransparentChange = false`. The wallet builds no candidate with an input of
any other transparent input class. -/
def isSourceClass (sc : SearchContext) (t : TransparentClass) : Bool :=
  sc.transparentSources.permitted t &&
    !(t.coinbase && (sc.requiresTransparentChange || !sc.payouts.transparentOutputs.isEmpty))

/-- The transparent input class `t` is a source class of the request exactly when the spend policy
of the caller permits `t`, and two facts hold if `t` has coinbase outputs: the payouts have no
transparent output, and `sc.requiresTransparentChange = false`. -/
theorem isSourceClass_eq_true_iff (sc : SearchContext) (t : TransparentClass) :
    sc.isSourceClass t = true ↔
      sc.transparentSources.permitted t = true ∧
        (t.coinbase = true →
          sc.payouts.transparentOutputs = [] ∧ sc.requiresTransparentChange = false) := by
  rw [isSourceClass, Bool.and_eq_true, ← List.isEmpty_iff]
  refine and_congr Iff.rfl ?_
  cases t.coinbase <;> cases sc.payouts.transparentOutputs.isEmpty <;>
    cases sc.requiresTransparentChange <;> decide

/-- The parameters of the call of a search. The argument `sc` is the fixed context. The result
holds the floor of the fee rule `sc.feeRule.floor`, the cap `sc.cap`, the value pools with
queries `sc.queried`, the policy for locked notes `sc.policy`, the source classes
`sc.isSourceClass`, and for each transparent input class its floor (`LayoutContext.classFloor`) and
its cap (`Limits.transparentCap`). -/
def params (sc : SearchContext) : SearchParams :=
  { floor := sc.feeRule.floor
    cap := sc.cap
    queried := sc.queried
    policy := sc.policy
    sourceClasses := sc.isSourceClass
    outputFloor := fun t => sc.layout.classFloor sc.feeRule (.transparent t)
    outputCap := sc.limits.transparentCap sc.layout }

/-- The floor of the parameters of the call is the floor of the fee rule. -/
theorem params_floor (sc : SearchContext) : sc.params.floor = sc.feeRule.floor :=
  rfl

/-- The cap of the parameters of the call is `Limits.cap` for the limits, the layout context and
the closure states of the rule context of every attempt. -/
theorem params_cap (sc : SearchContext) (k : AttemptKind) :
    sc.params.cap = sc.limits.cap sc.layout (sc.ruleContext k).closures :=
  rfl

/-- The value pools with queries of the parameters of the call are `sc.queried`. -/
theorem params_queried (sc : SearchContext) : sc.params.queried = sc.queried :=
  rfl

/-- The policy for locked notes of the parameters of the call is that of the fixed context. -/
theorem params_policy (sc : SearchContext) : sc.params.policy = sc.policy :=
  rfl

/-- The parameters of the call for `sc.withDustAction action` are those of `sc`. -/
theorem params_withDustAction (sc : SearchContext) (action : DustAction) :
    (sc.withDustAction action).params = sc.params :=
  rfl

/-! ## What the wallet guarantees about the fixed context -/

/-- The facts about the fixed context `sc` that the wallet guarantees before a search:

* the rule context of each kind of attempt has the guarantees of a context of the rules
  (`RuleContext.Guarantees`);
* each list that the change strategy returns when it is asked for one change output is a list
  without splits, with its successors (`BaseList`);
* for a request whose payments are all in the value pool `x`, when the account can receive change in
  `x`, all shielded change that the change strategy lists for the attempt of the kind `paymentPool`
  in `x` goes to `x`;
* for such a request, when the account cannot receive change in `x`, the change strategy lists for
  the attempt of the kind `paymentPool` in `x` the change modes of the attempt of the kind `general`
  with the only source value pool `x`.

The change strategies of `zcash_client_backend` have the last two properties. In the model, they are
fields of the guarantees. Every list can hold transparent change and a change mode without a change
output. The third property is about the shielded change of a list alone, and it holds for a list
without shielded change. -/
structure Guarantees (sc : SearchContext) : Prop where
  /-- The rule context of each kind of attempt has the guarantees of a context of the rules. -/
  rules : ∀ k, (sc.ruleContext k).Guarantees
  /-- Each list that the change strategy returns when it is asked for one change output is a list
  without splits, with its successors. -/
  baseLists : ∀ k src, BaseList (sc.listedModes k src)
  /-- For a request whose payments are all in the value pool `x`, and an account that can receive
  change in `x`, all shielded change that the change strategy lists for the attempt of the kind
  `paymentPool` in `x` goes to `x`: if the change of a listed change mode goes to the value pool
  `y`, then `y = x`. -/
  paymentPoolChange : ∀ x, sc.payouts.InOnePool x → sc.canReceiveChange x = true →
    ∀ m ∈ sc.changeModes .paymentPool (PoolSet.single x), ∀ y,
      changePool m.destination = some y → y = x
  /-- For a request whose payments are all in the value pool `x`, and an account that cannot receive
  change in `x`, the change strategy lists for the attempt of the kind `paymentPool` in `x` the
  change modes of the attempt of the kind `general` with the only source value pool `x`. -/
  paymentPoolFallback : ∀ x, sc.payouts.InOnePool x → sc.canReceiveChange x = false →
    sc.changeModes .paymentPool (PoolSet.single x) = sc.changeModes .general (PoolSet.single x)


/-- The guarantees do not depend on the dust action: if `sc` has the guarantees, then so does
`sc.withDustAction action`. -/
theorem Guarantees.withDustAction {sc : SearchContext} (h : sc.Guarantees)
    (action : DustAction) : (sc.withDustAction action).Guarantees where
  rules := fun k => by
    rw [ruleContext_withDustAction]
    exact (h.rules k).withDustAction action
  baseLists := h.baseLists
  paymentPoolChange := h.paymentPoolChange
  paymentPoolFallback := h.paymentPoolFallback

end SearchContext

end InputSelection
