import InputSelection.PotentialAttempts

/-!
# The checks of a request about transparent outputs and transparent sources

This module defines three checks of a request. They do not depend on the notes or on the transparent
outputs that the wallet holds:

* each transparent output that the request fixes is worth at least its relay dust threshold
  (`SearchContext.PayoutsAboveRelayDust`);
* a request with a transparent output among its payouts, or with the policy
  `requireTransparentChange`, does not name coinbase outputs as its only sources
  (`SearchContext.NotOnlyCoinbase`);
* a request that names an ephemeral receiver names no other transparent receiver
  (`SearchContext.EphemeralAlone`).

For each check there is a theorem with the condition under which it fails
(`SearchContext.not_payoutsAboveRelayDust_iff`, `SearchContext.not_notOnlyCoinbase_iff`,
`SearchContext.not_ephemeralAlone_iff`).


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

/-- The check that coinbase outputs are not the only sources of a request with a transparent output
among its payouts, or with the policy `requireTransparentChange`. The argument `sc` is the fixed
context. The proposition holds when one of these conditions holds:

* the payouts have no transparent output, neither a transparent payment nor an ephemeral output, and
  `sc.requiresTransparentChange = false`;
* the spend policy of the caller permits no transparent input class;
* it permits a transparent input class without coinbase outputs;
* the request has a value pool (`SearchContext.requestPools`), also one that is not usable.

A permitted value pool does not make the check pass for a request that names an ephemeral receiver,
because such a request has no value pool. The check is about what the request names. A permitted
class need not hold a spendable output. -/
def NotOnlyCoinbase (sc : SearchContext) : Prop :=
  (sc.payouts.transparentOutputs = [] ∧ sc.requiresTransparentChange = false) ∨
    (∀ t ∈ TransparentClass.all, sc.transparentSources.permitted t = false) ∨
    (∃ t ∈ TransparentClass.all,
      sc.transparentSources.permitted t = true ∧ t.coinbase = false) ∨
    ∃ x, sc.requestPools x = true

/-- `NotOnlyCoinbase` is decidable. -/
instance (sc : SearchContext) : Decidable sc.NotOnlyCoinbase :=
  inferInstanceAs (Decidable (_ ∨ _ ∨ _ ∨ _))

/-- The check of the coinbase outputs fails exactly when four conditions hold: the payouts have a
transparent output, or `sc.requiresTransparentChange = true`; the spend policy of the caller permits
some transparent input class; every transparent input class that it permits has coinbase outputs;
and the request has no value pool (`SearchContext.requestPools`). -/
theorem not_notOnlyCoinbase_iff (sc : SearchContext) :
    ¬ sc.NotOnlyCoinbase ↔
      (sc.payouts.transparentOutputs ≠ [] ∨ sc.requiresTransparentChange = true) ∧
        (∃ t, sc.transparentSources.permitted t = true) ∧
        (∀ t, sc.transparentSources.permitted t = true → t.coinbase = true) ∧
        ∀ x, sc.requestPools x = false := by
  simp only [NotOnlyCoinbase, not_or, not_exists, not_and, Bool.not_eq_false, Bool.not_eq_true]
  refine and_congr Decidable.imp_iff_not_or (and_congr ⟨fun h => ?_, fun ⟨t, ht⟩ h => ?_⟩ (and_congr
    ⟨fun h t => h t (TransparentClass.mem_all t), fun h t _ => h t⟩ Iff.rfl))
  · have hsome : ∃ t ∈ TransparentClass.all, sc.transparentSources.permitted t = true :=
      Decidable.byContradiction fun hno => h fun t ht =>
        Bool.eq_false_iff.mpr fun hp => hno ⟨t, ht, hp⟩
    obtain ⟨t, _, ht⟩ := hsome
    exact ⟨t, ht⟩
  · rw [h t (TransparentClass.mem_all t)] at ht
    nomatch ht

/-! ## An ephemeral receiver -/

/-- The check that a request that names an ephemeral receiver names no other transparent receiver.
The argument `sc` is the fixed context. The proposition holds when the request names no ephemeral
receiver, or when it names one ephemeral receiver and no other transparent receiver. The check does
not depend on the spend policy. A permitted value pool is no error for a request that names an
ephemeral receiver, and the request does not have the value pool as a source
(`SearchContext.requestPools`). -/
def EphemeralAlone (sc : SearchContext) : Prop :=
  sc.transparentSources.ephemeralReceivers = 0 ∨
    (sc.transparentSources.ephemeralReceivers = 1 ∧ sc.transparentSources.otherReceivers = 0)

/-- `EphemeralAlone` is decidable. -/
instance (sc : SearchContext) : Decidable sc.EphemeralAlone :=
  inferInstanceAs (Decidable (_ ∨ _))

/-- The check of the ephemeral receivers fails exactly when the request names an ephemeral receiver
and also a second ephemeral receiver, or a transparent receiver that is not ephemeral. -/
theorem not_ephemeralAlone_iff (sc : SearchContext) :
    ¬ sc.EphemeralAlone ↔
      1 ≤ sc.transparentSources.ephemeralReceivers ∧
        (2 ≤ sc.transparentSources.ephemeralReceivers ∨
          1 ≤ sc.transparentSources.otherReceivers) := by
  unfold EphemeralAlone
  omega

end SearchContext

end InputSelection
