import InputSelection.PotentialAttempts

/-!
# The checks of a request about transparent outputs and transparent sources

This module defines three checks of a request. They do not depend on the notes or on the transparent
outputs that the wallet holds:

* each transparent output that the request fixes is worth at least its relay dust threshold
  (`SearchContext.PayoutsAboveRelayDust`);
* a request with a transparent output among its payouts does not name coinbase outputs as its only
  sources (`SearchContext.NotOnlyCoinbase`);
* a request that names an ephemeral receiver names no other source (`SearchContext.EphemeralAlone`).

For each check there is a theorem with the condition under which it fails
(`SearchContext.not_payoutsAboveRelayDust_iff`, `SearchContext.not_notOnlyCoinbase_iff`,
`SearchContext.not_ephemeralAlone_iff`).

The module also defines the transparent source classes of a request (`SearchContext.isSourceClass`):
the permitted transparent input classes, without the classes with coinbase outputs when the payouts
have a transparent output. By a consensus rule, a transaction that spends a coinbase output has no
transparent output.

A ZIP 320 payment has two transactions. The model has the first alone, and its ephemeral output is a
payout. The wallet also compares each payment of the second transaction with its relay dust
threshold. Those payments are no payouts of the first transaction, and no check of the model
concerns them.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The relay dust threshold of the payouts -/

/-- The check that each transparent output that the request fixes is worth at least its relay dust
threshold. The argument `sc` is the fixed context. The proposition is that
`relayDustThreshold o.size ≤ o.value` for every output `o` of `sc.payouts.transparentOutputs`: the
outputs of the transparent payments, and the ephemeral output of a ZIP 320 payment. The check does
not depend on the dust action. -/
def PayoutsAboveRelayDust (sc : SearchContext) : Prop :=
  ∀ o ∈ sc.payouts.transparentOutputs, relayDustThreshold o.size ≤ o.value

/-- `PayoutsAboveRelayDust` is decidable. -/
instance (sc : SearchContext) : Decidable sc.PayoutsAboveRelayDust :=
  inferInstanceAs (Decidable
    (∀ o ∈ sc.payouts.transparentOutputs, relayDustThreshold o.size ≤ o.value))

/-- The check of the relay dust threshold fails exactly when some transparent output that the
request fixes is worth less than its relay dust threshold. -/
theorem not_payoutsAboveRelayDust_iff (sc : SearchContext) :
    ¬ sc.PayoutsAboveRelayDust ↔
      ∃ o ∈ sc.payouts.transparentOutputs, o.value < relayDustThreshold o.size :=
  ⟨fun h => Decidable.byContradiction fun hno =>
      h fun o ho => Nat.le_of_not_lt fun hlt => hno ⟨o, ho, hlt⟩,
    fun ⟨o, ho, hlt⟩ h => absurd hlt (Nat.not_lt.mpr (h o ho))⟩

/-! ## Coinbase outputs as sources -/

/-- Whether a transparent input class is a source class of the request. The argument `sc` is the
fixed context, and `t` is the class. The result is `true` when the spend policy of the caller
permits `t`, and `t` has no coinbase outputs or the payouts have no transparent output. The wallet
builds no candidate with an input of any other transparent input class. -/
def isSourceClass (sc : SearchContext) (t : TransparentClass) : Bool :=
  sc.transparentSources.permitted t &&
    !(t.coinbase && !sc.payouts.transparentOutputs.isEmpty)

/-- The transparent input class `t` is a source class of the request exactly when the spend policy
of the caller permits `t`, and the payouts have no transparent output if `t` has coinbase
outputs. -/
theorem isSourceClass_eq_true_iff (sc : SearchContext) (t : TransparentClass) :
    sc.isSourceClass t = true ↔
      sc.transparentSources.permitted t = true ∧
        (t.coinbase = true → sc.payouts.transparentOutputs = []) := by
  rw [isSourceClass, Bool.and_eq_true, ← List.isEmpty_iff]
  refine and_congr Iff.rfl ?_
  cases t.coinbase <;> cases sc.payouts.transparentOutputs.isEmpty <;> decide

/-- The check that coinbase outputs are not the only sources of a request with a transparent output
among its payouts. The argument `sc` is the fixed context. The proposition holds when one of these
conditions holds:

* the payouts have no transparent output, neither a transparent payment nor an ephemeral output;
* the spend policy of the caller permits no transparent input class;
* it permits a transparent input class without coinbase outputs;
* it permits a value pool, also one that is not usable.

The check is about what the request names. A permitted class need not hold a spendable output. -/
def NotOnlyCoinbase (sc : SearchContext) : Prop :=
  sc.payouts.transparentOutputs = [] ∨
    (∀ t ∈ TransparentClass.all, sc.transparentSources.permitted t = false) ∨
    (∃ t ∈ TransparentClass.all,
      sc.transparentSources.permitted t = true ∧ t.coinbase = false) ∨
    ∃ x, sc.permitted x = true

/-- `NotOnlyCoinbase` is decidable. -/
instance (sc : SearchContext) : Decidable sc.NotOnlyCoinbase :=
  inferInstanceAs (Decidable (_ ∨ _ ∨ _ ∨ _))

/-- The check of the coinbase outputs fails exactly when four conditions hold: the payouts have a
transparent output; the spend policy of the caller permits some transparent input class; every
transparent input class that it permits has coinbase outputs; and it permits no value pool. -/
theorem not_notOnlyCoinbase_iff (sc : SearchContext) :
    ¬ sc.NotOnlyCoinbase ↔
      sc.payouts.transparentOutputs ≠ [] ∧
        (∃ t, sc.transparentSources.permitted t = true) ∧
        (∀ t, sc.transparentSources.permitted t = true → t.coinbase = true) ∧
        ∀ x, sc.permitted x = false := by
  simp only [NotOnlyCoinbase, not_or, not_exists, not_and, Bool.not_eq_false, Bool.not_eq_true]
  refine and_congr Iff.rfl (and_congr ⟨fun h => ?_, fun ⟨t, ht⟩ h => ?_⟩ (and_congr
    ⟨fun h t => h t (TransparentClass.mem_all t), fun h t _ => h t⟩ Iff.rfl))
  · have hsome : ∃ t ∈ TransparentClass.all, sc.transparentSources.permitted t = true :=
      Decidable.byContradiction fun hno => h fun t ht =>
        Bool.eq_false_iff.mpr fun hp => hno ⟨t, ht, hp⟩
    obtain ⟨t, _, ht⟩ := hsome
    exact ⟨t, ht⟩
  · rw [h t (TransparentClass.mem_all t)] at ht
    nomatch ht

/-! ## An ephemeral receiver -/

/-- The check that a request that names an ephemeral receiver names no other source. The argument
`sc` is the fixed context. The proposition holds when the request names no ephemeral receiver, or
when it names one ephemeral receiver and no other transparent receiver, and the spend policy of the
caller permits no value pool. A permitted value pool counts also when it is not usable and when its
cap is 0. -/
def EphemeralAlone (sc : SearchContext) : Prop :=
  sc.transparentSources.ephemeralReceivers = 0 ∨
    (sc.transparentSources.ephemeralReceivers = 1 ∧
      sc.transparentSources.otherReceivers = 0 ∧ ∀ x, sc.permitted x = false)

/-- `EphemeralAlone` is decidable. -/
instance (sc : SearchContext) : Decidable sc.EphemeralAlone :=
  inferInstanceAs (Decidable (_ ∨ _))

/-- The check of the ephemeral receivers fails exactly when the request names an ephemeral receiver
and also a second ephemeral receiver, or another transparent receiver, or the spend policy of the
caller permits a value pool. -/
theorem not_ephemeralAlone_iff (sc : SearchContext) :
    ¬ sc.EphemeralAlone ↔
      1 ≤ sc.transparentSources.ephemeralReceivers ∧
        (2 ≤ sc.transparentSources.ephemeralReceivers ∨
          1 ≤ sc.transparentSources.otherReceivers ∨ ∃ x, sc.permitted x = true) := by
  have hpool : (∃ x, sc.permitted x = true) ↔ ¬ ∀ x, sc.permitted x = false := by
    simp only [Decidable.not_forall, Bool.not_eq_false]
  rw [EphemeralAlone, hpool]
  by_cases h : ∀ x, sc.permitted x = false
  · simp only [h, implies_true, and_true, not_true_eq_false, or_false]
    omega
  · simp only [h, and_false, or_false, not_false_eq_true, or_true, and_true]
    omega

end SearchContext

end InputSelection
