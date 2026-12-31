import InputSelection.SourceSummary
import InputSelection.ModeRuleV1

/-!
# The context of rules V0 to V3

This module defines the fixed values that the wallet uses when it applies rules V0, V1, V2 and
V3 to a candidate in a change mode (`RuleContext`). The module also defines the facts about these
values that the wallet guarantees before it applies the rules (`RuleContext.Guarantees`), which do
not depend on the dust action (`RuleContext.Guarantees.withDustAction`), and the condition that
every source value pool of a candidate is usable (`RuleContext.SourcesUsable`). The context with or
without a change memo is `RuleContext.withMemo`.

A closed value pool holds no payment under the guarantees. So the payments there are worth 0
(`RuleContext.NoClosedPoolPayment.paymentValue_eq_zero`), and every output there is a change output
(`RuleContext.NoClosedPoolPayment.outputCountIn_eq`). A value pool that holds a payment is open
(`RuleContext.Guarantees.closures_eq_notClosed`).
-/

namespace InputSelection

/-! ## The context of the rules -/

/-- The values that the wallet uses when it applies rules V0, V1, V2 and V3 to a
candidate in a change mode. A context holds these values for one evaluation of a
candidate. -/
structure RuleContext where
  /-- For each value pool, the closure state at the target height. The wallet uses the
  stricter of two states: the state that its caller supplies, and the state under the
  consensus rules. -/
  closures : PoolClosures
  /-- The payouts of the request, with the ZIP 233 amount. -/
  payouts : Payouts
  /-- The settings of rule V1. -/
  settings : ChangeSettings
  /-- The usable value pools. A value pool is usable when four conditions hold: its
  closure state is not "not active", a transaction of the version that the wallet
  creates can have a bundle of the value pool, the wallet can compute an anchor of the
  value pool at the anchor height, and the wallet can build a bundle of the value pool in the
  form that applies under its closure state. -/
  usable : PoolSet
  /-- The value pools in which the account can receive change: the usable value pools
  for which the account has a receiver, and that are not in the second stage of
  closure. -/
  canReceiveChange : PoolSet
  /-- The mode fee: for a change mode and spend counts, the fee in zatoshis under the fee
  rule of the wallet for the layout of a transaction with that change mode and those
  spend counts. The mode fee is the fee that rule V1 takes as its argument `fee`, and the
  fee of the balance equation. -/
  modeFee : ChangeMode → SpendCounts → Nat
  /-- For a source summary (`SourceSummary`), the change modes that the change strategy of the
  wallet lists, most preferred first. The change strategy has other inputs besides the source
  summary. This field holds the list that the change strategy returns for one fixed choice of those
  other inputs, and every use of one context refers to that one list. Rule V3 for a change mode `m`
  is membership of `m.withoutSplit` in this list. -/
  changeModes : SourceSummary → List ChangeMode

namespace RuleContext

/-- The auxiliary fee: the checked mode fee of the successor of a change mode. The argument `ctx` is
the context, `m` is the change mode, and `counts` is the spend counts. The result is
`Zatoshis.ofNat? (ctx.modeFee s.toMode counts)` for the successor `s` of `m`
(`ChangeMode.successor?`): `none` when that mode fee exceeds `MAX_MONEY`. Without a successor, the
result is `none`. The definition has no condition on the dust action or on the surplus, and applies
whenever `m` has a successor. The auxiliary fee is an argument of rule V1, and the model has no
notion of when the wallet asks the fee rule for it. Whether the wallet admits a surplus depends on
the auxiliary fee only for a positive surplus of at most `maxSurplusToFee`
(`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`). -/
def auxiliaryFee? (ctx : RuleContext) (m : ChangeMode) (counts : SpendCounts) : Option Zatoshis :=
  m.successor?.bind fun s => Zatoshis.ofNat? (ctx.modeFee s.toMode counts)

/-- The context `ctx` with the dust action `action`. Every other value of the result is
the value of `ctx`. -/
def withDustAction (ctx : RuleContext) (action : DustAction) : RuleContext :=
  { ctx with settings := ctx.settings.withDustAction action }

/-- The context `ctx` with or without a change memo: `hasMemo` is `true` when the caller gave one.
Every other value of the result is the value of `ctx`, also the listed change modes. -/
def withMemo (ctx : RuleContext) (hasMemo : Bool) : RuleContext :=
  { ctx with settings := ctx.settings.withMemo hasMemo }

/-- The closure states of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_closures (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).closures = ctx.closures :=
  rfl

/-- The payouts of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_payouts (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).payouts = ctx.payouts :=
  rfl

/-- The usable value pools of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_usable (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).usable = ctx.usable :=
  rfl

/-- The value pools in which the account can receive change are the same under
`ctx.withDustAction action` as under `ctx`. -/
@[simp]
theorem withDustAction_canReceiveChange (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).canReceiveChange = ctx.canReceiveChange :=
  rfl

/-- The mode fee of `ctx.withDustAction action` is that of `ctx`. -/
@[simp]
theorem withDustAction_modeFee (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).modeFee = ctx.modeFee :=
  rfl

/-- The listed change modes of `ctx.withDustAction action` are those of `ctx`. -/
@[simp]
theorem withDustAction_changeModes (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).changeModes = ctx.changeModes :=
  rfl

/-- The dust action of `ctx.withDustAction action` is `action`. -/
@[simp]
theorem withDustAction_action (ctx : RuleContext) (action : DustAction) :
    (ctx.withDustAction action).settings.dustPolicy.action = action :=
  rfl

/-! ## What the wallet guarantees about the context -/

/-- No usable value pool of `ctx` is in the state "not active": for every value pool
`x`, if `ctx.usable x = true`, then `ctx.closures x ≠ .notActive`. -/
def UsableActive (ctx : RuleContext) : Prop :=
  ∀ x, ctx.usable x = true → ctx.closures x ≠ .notActive

/-- Every value pool of `ctx` that holds a payment is usable: for every value pool `x`,
if `0 < ctx.payouts.paymentCount x`, then `ctx.usable x = true`. A payment of the value
zero counts as a payment. -/
def PaymentsUsable (ctx : RuleContext) : Prop :=
  ∀ x, 0 < ctx.payouts.paymentCount x → ctx.usable x = true

/-- No value pool of `ctx` in the first or the second stage of closure holds a payment, also none of
the value zero: for every value pool `x`, if `ctx.closures x = .firstStage` or
`ctx.closures x = .secondStage`, then `ctx.payouts.paymentCount x = 0`. This fact is stricter than
the rule of the first stage of closure (`Closure.Rule`), which holds for a payment of the value
zero. -/
def NoClosedPoolPayment (ctx : RuleContext) : Prop :=
  ∀ x, ctx.closures x = .firstStage ∨ ctx.closures x = .secondStage →
    ctx.payouts.paymentCount x = 0

/-- The account can receive change only in a usable value pool that is not in the second
stage of closure: for every value pool `x`, if `ctx.canReceiveChange x = true`, then
`ctx.usable x = true` and `ctx.closures x ≠ .secondStage`. -/
def ReceiveChangeUsable (ctx : RuleContext) : Prop :=
  ∀ x, ctx.canReceiveChange x = true → ctx.usable x = true ∧ ctx.closures x ≠ .secondStage

/-- The change of a listed change mode goes only to a value pool in which the account can receive
change. For every source summary `src`, every change mode `m` in `ctx.changeModes src`, and every
value pool `x`, if the change of `m` goes to `x`, then `ctx.canReceiveChange x = true`. -/
def ListedCanReceiveChange (ctx : RuleContext) : Prop :=
  ∀ src, ∀ m ∈ ctx.changeModes src, ∀ x,
    changePool m.destination = some x → ctx.canReceiveChange x = true

/-- A change mode that the change strategy lists has its change in a value pool in the first stage
of closure only if the notes of that value pool are the only source class. For every source summary
`src`, every change mode `m` in `ctx.changeModes src`, and every value pool `x` in the first stage
of closure, if the change of `m` goes to `x`, then `src.OnlySource x`: `x` is the only source value
pool, and no transparent input class is a source class. -/
def ListedFirstStageOnlySource (ctx : RuleContext) : Prop :=
  ∀ src, ∀ m ∈ ctx.changeModes src, ∀ x,
    changePool m.destination = some x → ctx.closures x = .firstStage → src.OnlySource x

/-- `UsableActive` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.UsableActive :=
  inferInstanceAs (Decidable (∀ x, ctx.usable x = true → ctx.closures x ≠ .notActive))

/-- `PaymentsUsable` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.PaymentsUsable :=
  inferInstanceAs (Decidable (∀ x, 0 < ctx.payouts.paymentCount x → ctx.usable x = true))

/-- `NoClosedPoolPayment` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.NoClosedPoolPayment :=
  inferInstanceAs
    (Decidable (∀ x, ctx.closures x = .firstStage ∨ ctx.closures x = .secondStage →
      ctx.payouts.paymentCount x = 0))

/-- `ReceiveChangeUsable` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ReceiveChangeUsable :=
  inferInstanceAs (Decidable (∀ x, ctx.canReceiveChange x = true →
    ctx.usable x = true ∧ ctx.closures x ≠ .secondStage))

/-- `ListedCanReceiveChange` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ListedCanReceiveChange :=
  inferInstanceAs (Decidable (∀ src, ∀ m ∈ ctx.changeModes src, ∀ x,
    changePool m.destination = some x → ctx.canReceiveChange x = true))

/-- `ListedFirstStageOnlySource` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.ListedFirstStageOnlySource :=
  inferInstanceAs (Decidable (∀ src, ∀ m ∈ ctx.changeModes src, ∀ x,
    changePool m.destination = some x → ctx.closures x = .firstStage → src.OnlySource x))

/-- The facts about the context `ctx` that the wallet guarantees before it applies rules
V0 to V3:

* no usable value pool is in the state "not active" (`UsableActive`);
* every value pool that holds a payment is usable (`PaymentsUsable`);
* no value pool in the first or the second stage of closure holds a payment
  (`NoClosedPoolPayment`);
* the account can receive change only in a usable value pool that is not in the second
  stage of closure (`ReceiveChangeUsable`);
* the change of a listed change mode goes only to a value pool in which the account can receive
  change (`ListedCanReceiveChange`);
* a change mode that the change strategy lists has its change in a value pool in the first stage of
  closure only if the notes of that value pool are the only source class: no other value pool is a
  source value pool, and no transparent input class is a source class
  (`ListedFirstStageOnlySource`).

The facts about listed change modes constrain only change modes with shielded change
outputs. -/
structure Guarantees (ctx : RuleContext) : Prop where
  /-- No usable value pool is in the state "not active". -/
  usableActive : ctx.UsableActive
  /-- Every value pool that holds a payment is usable. -/
  paymentsUsable : ctx.PaymentsUsable
  /-- No value pool in the first or the second stage of closure holds a payment. -/
  noClosedPoolPayment : ctx.NoClosedPoolPayment
  /-- The account can receive change only in a usable value pool that is not in the
  second stage of closure. -/
  receiveChangeUsable : ctx.ReceiveChangeUsable
  /-- The change of a listed change mode goes only to a value pool in which the account can receive
  change. Transparent change goes to no value pool. -/
  listedCanReceiveChange : ctx.ListedCanReceiveChange
  /-- A listed change mode has its change in a value pool in the first stage of closure only if the
  notes of that value pool are the only source class. -/
  listedFirstStageOnlySource : ctx.ListedFirstStageOnlySource

/-- `ctx.Guarantees` holds exactly when each of its six facts holds. -/
theorem guarantees_iff (ctx : RuleContext) :
    ctx.Guarantees ↔
      (ctx.UsableActive ∧ ctx.PaymentsUsable ∧ ctx.NoClosedPoolPayment ∧
        ctx.ReceiveChangeUsable ∧ ctx.ListedCanReceiveChange ∧
        ctx.ListedFirstStageOnlySource) := by
  constructor
  · intro h
    exact ⟨h.usableActive, h.paymentsUsable, h.noClosedPoolPayment, h.receiveChangeUsable,
      h.listedCanReceiveChange, h.listedFirstStageOnlySource⟩
  · intro ⟨h1, h2, h3, h4, h5, h6⟩
    exact ⟨h1, h2, h3, h4, h5, h6⟩

/-- `ctx.Guarantees` is decidable. -/
instance (ctx : RuleContext) : Decidable ctx.Guarantees :=
  decidable_of_iff _ (guarantees_iff ctx).symm

/-- The guarantees do not depend on the dust action: if `ctx` has the guarantees, then so does
`ctx.withDustAction action`. -/
theorem Guarantees.withDustAction {ctx : RuleContext} (h : ctx.Guarantees)
    (action : DustAction) : (ctx.withDustAction action).Guarantees where
  usableActive := h.usableActive
  paymentsUsable := h.paymentsUsable
  noClosedPoolPayment := h.noClosedPoolPayment
  receiveChangeUsable := h.receiveChangeUsable
  listedCanReceiveChange := h.listedCanReceiveChange
  listedFirstStageOnlySource := h.listedFirstStageOnlySource

/-- The payments in a closed value pool are worth 0. Let `ctx.NoClosedPoolPayment` hold for the
context `ctx`, and let the value pool `x` be in the first or the second stage of closure. Then
`ctx.payouts.paymentValue x = 0`. -/
theorem NoClosedPoolPayment.paymentValue_eq_zero {ctx : RuleContext} (h : ctx.NoClosedPoolPayment)
    {x : Pool} (hx : ctx.closures x = .firstStage ∨ ctx.closures x = .secondStage) :
    ctx.payouts.paymentValue x = 0 :=
  Payouts.paymentValue_eq_zero_of_paymentCount_eq_zero (h x hx)

/-- Every output of a transaction in a closed value pool is a change output. Let
`ctx.NoClosedPoolPayment` hold for the context `ctx`, and let the value pool `x` be in the first or
the second stage of closure. For the change destination `dest`, the number of outputs in `x`,
`ctx.payouts.outputCountIn dest x`, is the number of shielded change outputs in `x`,
`changeCountIn dest x`. -/
theorem NoClosedPoolPayment.outputCountIn_eq {ctx : RuleContext} (h : ctx.NoClosedPoolPayment)
    {x : Pool} (hx : ctx.closures x = .firstStage ∨ ctx.closures x = .secondStage)
    (dest : ChangeDestination) : ctx.payouts.outputCountIn dest x = changeCountIn dest x := by
  rw [Payouts.outputCountIn_eq_add_changeCountIn, h x hx, Nat.zero_add]

/-- Under the guarantees of the context `ctx`, a value pool that holds a payment is open. If the
value pool `x` has `0 < ctx.payouts.paymentCount x`, then `ctx.closures x = .notClosed`. A payment
of the value zero counts as a payment. -/
theorem Guarantees.closures_eq_notClosed {ctx : RuleContext} (h : ctx.Guarantees) {x : Pool}
    (hpay : 0 < ctx.payouts.paymentCount x) : ctx.closures x = .notClosed := by
  cases hx : ctx.closures x with
  | notClosed => rfl
  | firstStage => exact absurd (h.noClosedPoolPayment x (Or.inl hx)) (Nat.ne_of_gt hpay)
  | secondStage => exact absurd (h.noClosedPoolPayment x (Or.inr hx)) (Nat.ne_of_gt hpay)
  | notActive => exact absurd hx (h.usableActive x (h.paymentsUsable x hpay))

/-- Every source value pool of the candidate `c` is usable in the context `ctx`: for
every value pool `x`, if `0 < c.counts (.notes x)`, then `ctx.usable x = true`. -/
def SourcesUsable (ctx : RuleContext) (c : Candidate) : Prop :=
  ∀ x, 0 < c.counts (.notes x) → ctx.usable x = true

/-- `SourcesUsable` is decidable. -/
instance (ctx : RuleContext) (c : Candidate) : Decidable (ctx.SourcesUsable c) :=
  inferInstanceAs (Decidable (∀ x, 0 < c.counts (.notes x) → ctx.usable x = true))

end RuleContext

end InputSelection
