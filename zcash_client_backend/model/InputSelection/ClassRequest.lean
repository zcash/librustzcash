import InputSelection.AllFundsEverything
import InputSelection.ExcessRule

/-!
# Requests by class

In a request by class, a caller says for each value pool what the wallet takes from it: nothing, all
notes with a mode, or an exact amount. The caller can also ask for all legacy outputs, with a mode.
The transaction pays one transparent output of the account: the output of the request. It has the
exact amounts and the values of the inputs of the classes with "all", less the mode fee. This module
defines such a request (`ClassRequest`).

The mode of a class with "all" is `everything` or `maxSpendable` (`MaxSpendMode`). With
`everything`, the caller asks for every input of the class. With `maxSpendable`, the caller asks for
the inputs that one transaction can spend. A value pool with a positive exact amount is an exact
class. An exact amount of 0 names nothing (`ClassTake.exactAmount`).

The input classes of a request by class are those of all-funds requests. For a set of value pools,
with or without the legacy outputs, the module defines the all-funds request over these classes
(`ClassRequest.over`). Its residual output is the output of the request. Four of them are the parts
of a request by class:

* all classes that the request names (`ClassRequest.namedPart`);
* the classes with "all", under either mode (`ClassRequest.allPart`);
* the classes with `everything` (`ClassRequest.everythingPart`);
* the classes with `maxSpendable` (`ClassRequest.maxSpendablePart`).

So the lists, the numbers of eligible inputs, the test of the range and the reports of a part are
those of an all-funds request.

The module also defines the value pool of the change, when the transaction can have a change output
(`ClassRequest.changePool?`), the checks of the request in their order
(`ClassRequest.checkError?`), and the hypotheses of the theorems on a request by class
(`ClassRequest.Assumptions`).

The module holds these theorems:

* the input classes of a part (`ClassRequest.notes_mem_over_iff`,
  `ClassRequest.transparent_mem_over_iff`). The classes with `everything` and those with
  `maxSpendable` have no class in common (`ClassRequest.not_mem_everything_of_mem_maxSpendable`),
  and together they are the classes with "all" (`ClassRequest.mem_allPart_iff`). So the numbers of
  eligible inputs of the two parts sum to those of the part with "all"
  (`ClassRequest.eligibleCounts_allPart`);
* lists that agree with the view for the named classes agree with it for each part
  (`ClassRequest.agreesFor_over`), and a part passes the test of the range when the named classes
  do (`ClassRequest.passesRange_over`). So the assumptions of a request by class give those of an
  all-funds request for each part (`ClassRequest.assumptions_over`);
* the checks pass exactly when four conditions hold (`ClassRequest.checkError?_eq_none_iff`).

No definition or theorem of this module names a particular value pool or a particular input class.
Nothing depends on the kind of a transparent output: the classes of the legacy outputs are those
that the fixed context of the request permits.
-/

namespace InputSelection

/-! ## What a request takes from a class -/

/-- The mode of a class of which a request takes all inputs. The constructors are those of
`MaxSpendMode` of the crate `zcash_client_backend`. -/
inductive MaxSpendMode where
  /-- The inputs of the class that one transaction can spend. -/
  | maxSpendable
  /-- Every input of the class. -/
  | everything
  deriving DecidableEq, Repr

/-- What a request by class takes from a value pool, or from the legacy outputs. -/
inductive ClassTake where
  /-- Nothing. -/
  | nothing
  /-- All inputs, with the mode `mode`. -/
  | all (mode : MaxSpendMode)
  /-- Inputs for the exact amount `amount` in zatoshis. -/
  | exact (amount : Nat)
  deriving DecidableEq, Repr

namespace ClassTake

/-- The exact amount in zatoshis. The argument `take` is what a request takes from a class. The
result is 0 when `take` is no exact amount. So an exact amount of 0 is the same as no exact amount.
-/
def exactAmount (take : ClassTake) : Nat :=
  match take with
  | exact amount => amount
  | _ => 0

/-- Whether a request takes all inputs of a class with a given mode. The argument `take` is what
the request takes from the class, and `mode` is the mode. -/
def takesAll (take : ClassTake) (mode : MaxSpendMode) : Bool :=
  decide (take = all mode)

/-- Whether a request takes all inputs of a class, with either mode. The argument `take` is what the
request takes from the class. -/
def isAll (take : ClassTake) : Bool :=
  take.takesAll .maxSpendable || take.takesAll .everything

/-- A class of which a request takes all inputs has no exact amount. -/
theorem exactAmount_of_isAll {take : ClassTake} (h : take.isAll = true) :
    take.exactAmount = 0 := by
  cases take with
  | nothing => rfl
  | all _ => rfl
  | exact _ => nomatch h

end ClassTake

/-! ## Requests and their errors -/

/-- An error of a request by class. The errors that a payment and an all-funds request have too are
in `request`. -/
inductive ClassRequestError where
  /-- The caller gave an exact amount for the legacy outputs. -/
  | exactLegacyAmount
  /-- The account has no receiver for the output of the request. -/
  | noOutputReceiver
  /-- The request names the value pool `pool`, and `pool` is not usable. It is the first such value
  pool in the pool order. -/
  | namedPoolNotUsable (pool : Pool)
  /-- An error that other requests have too. -/
  | request (err : RequestError)
  deriving DecidableEq, Repr

/-- A request by class. The request has no other payout, no ZIP 233 amount and no change memo.
-/
structure ClassRequest where
  /-- The fixed context. The wallet does not use its payouts, its permitted value pools, its lists
  of change modes, its note selection, its value for a change memo or its value
  `requiresTransparentChange`. The transparent input classes that it permits are those of the legacy
  outputs, also the classes with coinbase outputs. No coinbase output is an input: the transaction
  has a transparent output. -/
  context : SearchContext
  /-- What the request takes from each value pool. -/
  pools : Pool → ClassTake
  /-- What the request takes from the legacy outputs, at all receivers of the account that are not
  ephemeral. An exact amount is an error of the request (`ClassRequest.checkError?`), also the
  amount 0. -/
  legacy : ClassTake
  /-- The serialized size in bytes of the output of the request. -/
  outputSize : Nat
  /-- Whether the account has a receiver for the output of the request. It is no fact about change.
  -/
  hasOutputReceiver : Bool
  /-- The value pool of the change output. Whether the account can receive change there is a fact of
  the fixed context (`SearchContext.canReceiveChange`). -/
  poolOfChange : Pool

namespace ClassRequest

/-- The settings of rule V1. The argument `q` is the request. The result is the settings of the
fixed context without a change memo. -/
def settings (q : ClassRequest) : ChangeSettings :=
  q.context.settings.withMemo false

/-- The exact amount in zatoshis for a value pool, and 0 without one. The argument `q` is the
request, and `x` is the value pool. The value pool is an exact class when the result is positive. -/
def exactAmount (q : ClassRequest) (x : Pool) : Nat :=
  (q.pools x).exactAmount

/-! ## The parts of a request -/

/-- The all-funds request over a set of input classes. The argument `q` is the request by class,
`pools` is the value pools, and `legacy` is `true` when the classes of the legacy outputs are in the
set. The result has no other payout. Its residual output is the output of the request by class, with
the least value 1, and it has no bound on the spend counts. The spend policy permits the value pools
`pools`, and the classes of the legacy outputs when `legacy` is `true`. Every other value is that of
the request by class. -/
def over (q : ClassRequest) (pools : PoolSet) (legacy : Bool) : AllFundsRequest where
  context :=
    { q.context with
      payouts := .empty
      settings := q.settings
      permitted := pools
      transparentSources := { q.context.transparentSources with
        permitted := fun t => legacy && q.context.transparentSources.permitted t } }
  residualOutput := .transparentOutput q.outputSize
  leastValue := 1
  leastValue_pos := Nat.one_pos
  pathBound := .unbounded

/-- The classes of which the request takes every input. The argument `q` is the request. -/
def everythingPart (q : ClassRequest) : AllFundsRequest :=
  q.over (fun x => (q.pools x).takesAll .everything) (q.legacy.takesAll .everything)

/-- The classes of which the request takes the inputs that one transaction can spend. The argument
`q` is the request. -/
def maxSpendablePart (q : ClassRequest) : AllFundsRequest :=
  q.over (fun x => (q.pools x).takesAll .maxSpendable) (q.legacy.takesAll .maxSpendable)

/-- The classes of which the request takes all inputs, with either mode. The argument `q` is the
request. -/
def allPart (q : ClassRequest) : AllFundsRequest :=
  q.over (fun x => (q.pools x).isAll) q.legacy.isAll

/-- Whether a request names a value pool: it takes all notes of the value pool, or a positive exact
amount. The argument `q` is the request, and `x` is the value pool. -/
def names (q : ClassRequest) (x : Pool) : Bool :=
  (q.pools x).isAll || decide (0 < q.exactAmount x)

/-- All input classes that the request names. The argument `q` is the request. -/
def namedPart (q : ClassRequest) : AllFundsRequest :=
  q.over q.names q.legacy.isAll

/-- The parameters of the call for a request. The argument `q` is the request. The value pools with
queries are the named ones, also those with the cap 0. The floors, the caps and the policy are the
same for every part. -/
def params (q : ClassRequest) : SearchParams :=
  q.namedPart.params

/-- The lock classes of the lists of a request: all lock classes of the policy together. The
argument `q` is the request. They are the same for every part. -/
def locks (q : ClassRequest) : AttemptLocks :=
  q.namedPart.locks

/-- The least value in zatoshis of the output of the request. The argument `q` is the request. The
result is the relay dust threshold of the output, which is at least 1. -/
def leastValue (q : ClassRequest) : Nat :=
  q.namedPart.leastResidual

/-- The value pool of the change, when the transaction can have a change output. The argument `q` is
the request. The result is `some q.poolOfChange` when three conditions hold: the request has an
exact class; the account can receive change in that value pool; and the value pool is open. It is
`none` otherwise. -/
def changePool? (q : ClassRequest) : Option Pool :=
  if (∃ x, 0 < q.exactAmount x) ∧ q.context.canReceiveChange q.poolOfChange = true ∧
      q.context.closures q.poolOfChange = .notClosed then some q.poolOfChange
  else none

/-- The least value of the output is the relay dust threshold of the output. -/
theorem leastValue_eq (q : ClassRequest) : q.leastValue = relayDustThreshold q.outputSize :=
  Nat.max_eq_right (relayDustThreshold_pos q.outputSize)

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {pools : PoolSet}
  {legacy : Bool}

/-! ## The input classes of a part -/

/-- The notes of the value pool `x` are an input class of a part exactly when `x` is usable and in
the set of value pools of the part. -/
theorem notes_mem_over_iff (x : Pool) :
    .notes x ∈ (q.over pools legacy).classes ↔ q.context.usable x = true ∧ pools x = true :=
  ((q.over pools legacy).notes_mem_classes_iff x).trans (Bool.and_eq_true_iff)

/-- The transparent input class `t` is an input class of a part exactly when the part has the legacy
outputs, `t` is a class of them, and `t` has no coinbase outputs. -/
theorem transparent_mem_over_iff (t : TransparentClass) :
    .transparent t ∈ (q.over pools legacy).classes ↔
      legacy = true ∧ q.context.transparentSources.permitted t = true ∧ t.coinbase = false := by
  refine ((q.over pools legacy).transparent_mem_classes_iff t).trans
    ((SearchContext.isSourceClass_eq_true_iff _ t).trans ?_)
  have hout : ((q.over pools legacy).contextWith 0).payouts.transparentOutputs ≠ [] :=
    List.cons_ne_nil _ _
  have hpermitted : ((q.over pools legacy).contextWith 0).transparentSources.permitted t =
      (legacy && q.context.transparentSources.permitted t) := rfl
  rw [hpermitted, Bool.and_eq_true, and_assoc]
  refine and_congr_right fun _ => and_congr_right fun _ => ?_
  cases t.coinbase
  · exact iff_of_true (fun h => (nomatch h)) rfl
  · exact iff_of_false (fun h => hout (h rfl).1) Bool.noConfusion

/-- A part with fewer value pools, and with the legacy outputs only when the other part has them,
has no further input class. -/
theorem mem_over_of_mem_over {pools' : PoolSet} {legacy' : Bool}
    (hpools : ∀ x, pools x = true → pools' x = true) (hlegacy : legacy = true → legacy' = true)
    (k : InputClass) :
    k ∈ (q.over pools legacy).classes → k ∈ (q.over pools' legacy').classes := by
  refine InputClass.of_notes_of_transparent (P := fun k => k ∈ (q.over pools legacy).classes →
    k ∈ (q.over pools' legacy').classes) (fun x h => ?_) (fun t h => ?_) k
  · obtain ⟨husable, hx⟩ := (notes_mem_over_iff x).mp h
    exact (notes_mem_over_iff x).mpr ⟨husable, hpools x hx⟩
  · obtain ⟨hl, ht⟩ := (transparent_mem_over_iff t).mp h
    exact (transparent_mem_over_iff t).mpr ⟨hlegacy hl, ht⟩

/-- An input class of which the request takes all inputs has one of the two modes. -/
theorem mem_allPart_iff (k : InputClass) :
    k ∈ q.allPart.classes ↔ k ∈ q.maxSpendablePart.classes ∨ k ∈ q.everythingPart.classes := by
  refine InputClass.of_notes_of_transparent (P := fun k => k ∈ q.allPart.classes ↔
    k ∈ q.maxSpendablePart.classes ∨ k ∈ q.everythingPart.classes) (fun x => ?_) (fun t => ?_) k
  · refine (notes_mem_over_iff x).trans (Iff.trans ?_
      (or_congr (notes_mem_over_iff x) (notes_mem_over_iff x)).symm)
    rw [← and_or_left, ClassTake.isAll, Bool.or_eq_true]
  · refine (transparent_mem_over_iff t).trans (Iff.trans ?_
      (or_congr (transparent_mem_over_iff t) (transparent_mem_over_iff t)).symm)
    rw [← or_and_right, ClassTake.isAll, Bool.or_eq_true]

/-- No input class has both modes. -/
theorem not_mem_everything_of_mem_maxSpendable (k : InputClass) :
    k ∈ q.maxSpendablePart.classes → k ∉ q.everythingPart.classes := by
  have hmode : ∀ take : ClassTake, take.takesAll .maxSpendable = true →
      take.takesAll .everything ≠ true := fun take h h' => by
    nomatch (of_decide_eq_true h).symm.trans (of_decide_eq_true h')
  refine InputClass.of_notes_of_transparent (P := fun k => k ∈ q.maxSpendablePart.classes →
    k ∉ q.everythingPart.classes) (fun x h h' => ?_) (fun t h h' => ?_) k
  · exact hmode _ ((notes_mem_over_iff x).mp h).2 ((notes_mem_over_iff x).mp h').2
  · exact hmode _ ((transparent_mem_over_iff t).mp h).1 ((transparent_mem_over_iff t).mp h').1

/-- Every input class of which the request takes all inputs is a named input class. -/
theorem mem_namedPart_of_mem_allPart {k : InputClass} (h : k ∈ q.allPart.classes) :
    k ∈ q.namedPart.classes :=
  mem_over_of_mem_over (fun x hx => by rw [names, hx]; rfl) id k h

/-- The number of eligible inputs of a class of which the request takes all inputs is the sum of the
numbers under the two modes, of which at most one is positive. -/
theorem eligibleCounts_allPart (k : InputClass) : q.allPart.eligibleCounts lists k =
    q.maxSpendablePart.eligibleCounts lists k + q.everythingPart.eligibleCounts lists k := by
  unfold AllFundsRequest.eligibleCounts
  by_cases hmax : k ∈ q.maxSpendablePart.classes
  · rw [ite_eq_left ((mem_allPart_iff k).mpr (Or.inl hmax)), ite_eq_left hmax,
      ite_eq_right (not_mem_everything_of_mem_maxSpendable k hmax)]
    rfl
  · rw [ite_eq_right hmax, Nat.zero_add]
    by_cases hevery : k ∈ q.everythingPart.classes
    · rw [ite_eq_left ((mem_allPart_iff k).mpr (Or.inr hevery)), ite_eq_left hevery]
      rfl
    · rw [ite_eq_right fun h => ((mem_allPart_iff k).mp h).elim hmax hevery, ite_eq_right hevery]

/-! ## The checks of a request -/

/-- The first check that a request by class fails. The argument `q` is the request. The wallet makes
the checks in this order:

* the legacy outputs have no exact amount, also not 0;
* the account has a receiver for the output of the request;
* every value pool that the request names is usable. A value pool with the exact amount 0 is not
  named;
* every value pool whose bundle the padding of the caller requires is usable
  (`SearchContext.firstRequiredNotUsable?`).

The result is the error of the first check that fails, and `none` when all checks pass. The other
checks of a payment (`SearchContext.checkError?`) are no checks of a request by class. The request
has no other payout, names no ephemeral receiver, and names all legacy outputs, not only coinbase
outputs. It makes no attempts, so the check for a change mode of a potential attempt does not apply.
The model does not have the check that the transaction version is valid at the target height. -/
def checkError? (q : ClassRequest) : Option ClassRequestError :=
  match q.legacy with
  | .exact _ => some .exactLegacyAmount
  | _ =>
    if q.hasOutputReceiver = false then some .noOutputReceiver
    else match Pool.first? fun x => q.names x && !q.context.usable x with
      | some x => some (.namedPoolNotUsable x)
      | none => q.context.firstRequiredNotUsable?.map fun x => .request (.requiredBundleNotUsable x)

/-- The checks of a request pass exactly when four conditions hold: the legacy outputs have no exact
amount; the account has a receiver for the output of the request; every named value pool is usable;
and every value pool whose bundle the padding of the caller requires is usable. -/
theorem checkError?_eq_none_iff :
    q.checkError? = none ↔ (∀ amount, q.legacy ≠ .exact amount) ∧ q.hasOutputReceiver = true ∧
      (∀ x, q.names x = true → q.context.usable x = true) ∧ q.context.RequiredBundlesUsable := by
  have hrest : (if q.hasOutputReceiver = false then some ClassRequestError.noOutputReceiver
      else match Pool.first? fun x => q.names x && !q.context.usable x with
        | some x => some (.namedPoolNotUsable x)
        | none =>
          q.context.firstRequiredNotUsable?.map fun x => .request (.requiredBundleNotUsable x)) =
      none ↔ q.hasOutputReceiver = true ∧
        (∀ x, q.names x = true → q.context.usable x = true) ∧ q.context.RequiredBundlesUsable := by
    cases q.hasOutputReceiver with
    | false => exact iff_of_false (fun h => (nomatch h)) fun h => nomatch h.1
    | true =>
      rw [ite_eq_right Bool.noConfusion, and_iff_right rfl]
      cases hfirst : Pool.first? fun x => q.names x && !q.context.usable x with
      | some x =>
        have hx := Bool.and_eq_true_iff.mp ((Pool.first?_eq_some_iff _ x).mp hfirst).1
        refine iff_of_false (fun h => (nomatch h)) fun h => ?_
        have husable := h.1 x hx.1
        rw [husable] at hx
        nomatch hx.2
      | none =>
        dsimp only
        rw [Option.map_eq_none_iff, SearchContext.firstRequiredNotUsable?_eq_none_iff]
        refine (and_iff_right fun x hx => ?_).symm
        have hnot := (Pool.first?_eq_none_iff _).mp hfirst x
        rw [hx, Bool.true_and, Bool.not_eq_false'] at hnot
        exact hnot
  unfold checkError?
  cases hlegacy : q.legacy with
  | nothing => exact hrest.trans (and_iff_right fun _ h => nomatch h).symm
  | all _ => exact hrest.trans (and_iff_right fun _ h => nomatch h).symm
  | exact amount => exact iff_of_false (fun h => (nomatch h)) fun h => h.1 amount rfl

/-! ## The view and the assumptions -/

/-- Lists that agree with the view for the named classes agree with it for a part. The value pools
of the part are named, and the part has the legacy outputs only when the request names them. -/
theorem agreesFor_over (hagree : lists.AgreesFor v q.params [q.locks])
    (hpools : ∀ x, pools x = true → q.names x = true)
    (hlegacy : legacy = true → q.legacy.isAll = true) :
    lists.AgreesFor v (q.over pools legacy).params [q.locks] := by
  have hclass : ∀ t, (q.over pools legacy).params.sourceClasses t = true →
      q.params.sourceClasses t = true := fun t ht =>
    (AllFundsRequest.transparent_mem_classes_iff _ t).mp (mem_over_of_mem_over hpools hlegacy _
      ((AllFundsRequest.transparent_mem_classes_iff _ t).mpr ht))
  exact
    { notes := fun x hx => hagree.notes x ((AllFundsRequest.notes_mem_classes_iff _ x).mp
        (mem_over_of_mem_over hpools hlegacy _
          ((AllFundsRequest.notes_mem_classes_iff _ x).mpr hx)))
      outputs := fun L hL t ht => hagree.outputs L hL t (hclass t ht)
      totals := fun t ht => hagree.totals t (hclass t ht)
      counts := fun t ht => hagree.counts t (hclass t ht) }

/-- A part passes the test of the range when the named classes do. The value pools of the part are
named, and the part has the legacy outputs only when the request names them. -/
theorem passesRange_over (hpass : q.namedPart.passesRange lists = true)
    (hpools : ∀ x, pools x = true → q.names x = true)
    (hlegacy : legacy = true → q.legacy.isAll = true) :
    (q.over pools legacy).passesRange lists = true := by
  obtain ⟨hsome, hle⟩ := (AllFundsRequest.passesRange_eq_true_iff ..).mp hpass
  have hsub := mem_over_of_mem_over (q := q) hpools hlegacy
  exact (AllFundsRequest.passesRange_eq_true_iff ..).mpr ⟨fun k hk => hsome k (hsub k hk),
    Nat.le_trans (ListSum.sum_map_le_of_nodup_of_subset _ (AllFundsRequest.nodup_classes _) hsub)
      hle⟩

/-- The hypotheses of the theorems on a request by class. The argument `q` is the request, `lists`
is the lists, and `v` is the view. -/
structure Assumptions (q : ClassRequest) (lists : SearchLists) (v : WalletView) : Prop where
  /-- The request passes its checks. -/
  passesChecks : q.checkError? = none
  /-- No usable value pool is in the state "not active". The usable value pools that the wallet
  computes have this property. -/
  usableActive : ∀ x, q.context.usable x = true → q.context.closures x ≠ .notActive
  /-- The account can receive change only in a usable value pool that is not in the second stage of
  closure. The value pools of `canReceiveChange` that the wallet computes have this property. -/
  receiveChangeUsable : ∀ x, q.context.canReceiveChange x = true →
    q.context.usable x = true ∧ q.context.closures x ≠ .secondStage
  /-- The lists agree with the view for all named classes, in all lock classes of the policy
  together. Storage answers the queries of the wallet from this view. -/
  agrees : lists.AgreesFor v q.params [q.locks]
  /-- The named classes pass the test of the range. -/
  passesRange : q.namedPart.passesRange lists = true
  /-- The size estimate does not fall as a layout grows, and covers the spends. -/
  validEstimate : q.context.layout.ValidEstimate
  /-- The size estimate covers the transparent inputs. -/
  coversTransparentInputs : q.context.layout.EstimateCoversTransparentInputs
  /-- The inputs of each class of the legacy outputs have a positive size. -/
  classSize_pos : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t

/-- The assumptions of a request by class give those of the all-funds request over a part. The value
pools of the part are named, and the part has the legacy outputs only when the request names them.
-/
theorem assumptions_over (ha : q.Assumptions lists v)
    (hpools : ∀ x, pools x = true → q.names x = true)
    (hlegacy : legacy = true → q.legacy.isAll = true) :
    (q.over pools legacy).Assumptions lists v where
  preconditions :=
    { usableActive := ha.usableActive
      paymentsUsable := fun _ h => absurd h (Nat.lt_irrefl 0)
      noClosedPoolPayment := fun _ _ => rfl
      receiveChangeUsable := ha.receiveChangeUsable
      listedCanReceiveChange := fun _ m hm x hx => by
        rw [List.mem_singleton.mp hm] at hx
        nomatch hx
      listedFirstStageSource := fun _ m hm x hx _ => by
        rw [List.mem_singleton.mp hm] at hx
        nomatch hx }
  agrees := agreesFor_over ha.agrees hpools hlegacy
  passesRange := passesRange_over ha.passesRange hpools hlegacy
  validEstimate := ha.validEstimate
  coversTransparentInputs := ha.coversTransparentInputs
  classSize_pos := fun t ht => ha.classSize_pos t ((AllFundsRequest.transparent_mem_classes_iff _
    t).mp (mem_over_of_mem_over hpools hlegacy _
      ((AllFundsRequest.transparent_mem_classes_iff _ t).mpr ht)))

/-- The assumptions for the classes with "all". -/
theorem Assumptions.allPart (ha : q.Assumptions lists v) : q.allPart.Assumptions lists v :=
  assumptions_over ha (fun x hx => by rw [names, hx]; rfl) id

/-- The assumptions for the classes with `everything`. -/
theorem Assumptions.everythingPart (ha : q.Assumptions lists v) :
    q.everythingPart.Assumptions lists v :=
  assumptions_over ha (fun x hx => by rw [names, ClassTake.isAll, hx, Bool.or_true]; rfl)
    fun h => by rw [ClassTake.isAll, h, Bool.or_true]

/-- The assumptions for the classes with `maxSpendable`. -/
theorem Assumptions.maxSpendablePart (ha : q.Assumptions lists v) :
    q.maxSpendablePart.Assumptions lists v :=
  assumptions_over ha (fun x hx => by rw [names, ClassTake.isAll, hx]; rfl)
    fun h => by rw [ClassTake.isAll, h]; rfl

end ClassRequest

end InputSelection
