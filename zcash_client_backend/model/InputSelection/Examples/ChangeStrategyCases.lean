import InputSelection.ChangeStrategy
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.ChangeStrategyFixtures

/-!
# Examples for the list of change modes of a change strategy

The value pools of the shielded change for both kinds of attempt and without a source value pool;
the list of change modes for each case of `ChangeStrategy.modes`; the lists that are a change mode
without a change output alone, and the lists without a change mode; the list with a change memo in
each case; the post-quantum change output; the theorem of each case instantiated; and the fixed
context with the lists of a change strategy for another dust action.

Most examples have the closure states `fromNU8`: Sapling and Orchard are in the first stage of
closure, and Ironwood is open. The change strategies are those of `strategyWith`, with the fallback
value pool Sapling.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ChangeStrategyCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU6_3 fromNU8 allPools onlyPool ironwoodPayment ironwoodOne orchardOne
    saplingOne requestSearch)
open InputSelection.Examples.TransparentFixtures
  (p2pkhChange p2pkhMode pqChange twoTransparentPayments)
open InputSelection.Examples.NoChangeFixtures (noChangeThenP2pkh noChangeThenIronwood noChangeLast)
open InputSelection.Examples.ChangeStrategyFixtures

/-! ## The value pools of the shielded change -/

/-- The value pools of a set in one closure state come in the reverse of the pool order. -/
example :
    PoolClosures.poolsIn fromNU8 .firstStage allPools = [.orchard, .sapling] ∧
      PoolClosures.poolsIn fromNU8 .notClosed allPools = [.ironwood] ∧
      PoolClosures.poolsIn fromNU8 .firstStage (onlyPool .ironwood) = [] := by
  decide

/-- Every value pool of a set in the first stage of closure is in the set and in that closure state,
by `PoolClosures.mem_poolsIn_iff`. -/
example (U : PoolSet) (x : Pool) (h : x ∈ PoolClosures.poolsIn fromNU8 .firstStage U) :
    U x = true ∧ fromNU8 x = .firstStage :=
  PoolClosures.mem_poolsIn_iff.mp h

/-- An attempt of the kind `general` with the source value pool Orchard, in the first stage of
closure. When the account can receive change in every value pool, the change goes to Ironwood, the
only open value pool. When the account can receive change only in Orchard, the change goes to
Orchard. When it can receive change only in Sapling, which is in the first stage of closure and no
source value pool, there is no value pool for the change. -/
example :
    let s := strategyWith .shieldChange
    s.changePools fromNU8 allPools .general (.single .orchard) = [.ironwood] ∧
      s.changePools fromNU8 (onlyPool .orchard) .general (.single .orchard) = [.orchard] ∧
      s.changePools fromNU8 (onlyPool .sapling) .general (.single .orchard) = [] := by
  decide

/-- An attempt of the kind `paymentPool` with the source value pool Sapling, when Sapling and
Ironwood are open. The change goes to Sapling alone when the account can receive change there.
When it cannot, the value pools are those of an attempt of the kind `general`. -/
example :
    let s := strategyWith .shieldChange
    s.changePools fromNU6_3 allPools .paymentPool (.single .sapling) = [.sapling] ∧
      s.changePools fromNU6_3 allPools .general (.single .sapling) = [.ironwood, .sapling] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .paymentPool (.single .sapling) = [.ironwood] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .general (.single .sapling) = [.ironwood] := by
  decide

/-- Without a source value pool, the fallback value pool Sapling comes first when it is open and the
account can receive change there. It has no place in the list when it is closed, and when the
account cannot receive change there. -/
example (k : AttemptKind) :
    let s := strategyWith .shieldChange
    s.changePools fromNU6_3 allPools k noPools = [.sapling, .ironwood] ∧
      s.changePools fromNU8 allPools k noPools = [.ironwood] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) k noPools = [.ironwood] := by
  cases k <;> decide

/-- The theorems about the parts of `ChangeStrategy.changePools`, for every change strategy `s`: the
kind `paymentPool` with a receiver in the source value pool, and without one; the fallback value
pool in the list, and not in the list. -/
example (s : ChangeStrategy) (hs : s.fallbackPool = .sapling) :
    s.changePools fromNU6_3 allPools .paymentPool (.single .sapling) =
        (PoolSet.single .sapling).members.filter allPools ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .paymentPool (.single .sapling) =
        ChangeStrategy.generalPools fromNU6_3 (onlyPool .ironwood) (.single .sapling) ∧
      s.changePools fromNU6_3 allPools .general noPools =
        s.fallbackPool ::
          (ChangeStrategy.generalPools fromNU6_3 allPools noPools).erase s.fallbackPool ∧
      s.changePools fromNU8 allPools .general noPools =
        ChangeStrategy.generalPools fromNU8 allPools noPools :=
  ⟨ChangeStrategy.changePools_paymentPool (by decide) (by decide),
    ChangeStrategy.changePools_general (by decide) (Or.inr (by decide)),
    ChangeStrategy.changePools_of_fallback (by decide) (by rw [hs]; decide),
    ChangeStrategy.changePools_of_no_fallback (by decide) (by rw [hs]; decide)⟩

/-- The two values of `ChangeStrategy.generalPools`, by `ChangeStrategy.generalPools_of_open` and
`ChangeStrategy.generalPools_of_no_open`. -/
example (U : PoolSet) :
    ChangeStrategy.generalPools fromNU8 allPools U =
        PoolClosures.poolsIn fromNU8 .notClosed allPools ∧
      ChangeStrategy.generalPools fromNU8 (onlyPool .orchard) U =
        PoolClosures.poolsIn fromNU8 .firstStage fun x => U x && onlyPool .orchard x :=
  ⟨ChangeStrategy.generalPools_of_open (by decide) U,
    ChangeStrategy.generalPools_of_no_open (by decide) U⟩

/-! ## A source class with coinbase outputs -/

/-- With a coinbase output as an input and no source value pool, the list has a change mode without
a change output before the shielded change, for every policy. When the account can receive change in
no value pool, the list is that change mode alone, without a successor. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    s.modes false fromNU8 allPools ironwoodPayment .general (coinbaseWith noPools) =
        [noChangeThenIronwood, ironwoodOne] ∧
      s.modes false fromNU8 noPools ironwoodPayment .general (coinbaseWith noPools) =
        [noChangeLast] := by
  cases policy <;> decide

/-- With a coinbase output as an input and a source value pool, the list has the shielded change
alone. When the account can receive change in no value pool, the list is empty: it has neither a
change mode without a change output nor transparent change. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    s.modes false fromNU8 allPools ironwoodPayment .general (coinbaseWith (.single .orchard)) =
        [ironwoodOne] ∧
      s.modes false fromNU8 noPools ironwoodPayment .general (coinbaseWith (.single .orchard)) =
        [] := by
  cases policy <;> decide

/-! ## A source value pool, or a change memo -/

/-- With notes of Orchard and no transparent input, for every policy. The list has the shielded
change when the account can receive change in a value pool. When it cannot, the list is the P2PKH
change output, and it is empty for an account without a transparent change output. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    s.modes false fromNU8 allPools ironwoodPayment .general (.ofPools (.single .orchard)) =
        [ironwoodOne] ∧
      s.modes false fromNU8 (onlyPool .orchard) ironwoodPayment .general
        (.ofPools (.single .orchard)) = [orchardOne] ∧
      s.modes false fromNU8 noPools ironwoodPayment .general (.ofPools (.single .orchard)) =
        [p2pkhMode] ∧
      ({ s with accountTransparentChange? := none }).modes false fromNU8 noPools ironwoodPayment
        .general (.ofPools (.single .orchard)) = [] := by
  cases policy <;> decide

/-- Between NU5 and NU6.3, with every value pool that is active open, the list has more than one
shielded change mode, the last value pool of the pool order first. -/
example :
    (strategyWith .shieldChange).modes false fromNU5UntilNU6_3 (PoolSet.ofBools true true false)
      ironwoodPayment .general (.ofPools (.single .orchard)) = [orchardOne, saplingOne] := by
  decide

/-! ## Transparent change by the policy -/

/-- With the policy `transparentChangeFromTransparentInputs` and transparent inputs alone, the list
has a change mode without a change output and then the P2PKH change output, also with a payment in
Ironwood. When the account has no transparent change output, the list is the change mode without a
change output alone. -/
example :
    let s := strategyWith .transparentChangeFromTransparentInputs
    s.modes false fromNU8 allPools ironwoodPayment .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] ∧
      ({ s with accountTransparentChange? := none }).modes false fromNU8 allPools ironwoodPayment
        .general (withoutNotes false) = [noChangeLast] := by
  decide

/-- With the policy `transparentChangeAllowed`, transparent inputs alone and transparent payments
alone, the list has a change mode without a change output and then the P2PKH change output. When the
account has no transparent change output, the list is the change mode without a change output alone,
although the account can receive change in every value pool. With a payment of 40,000 in Ironwood,
the list has the shielded change alone. -/
example :
    let s := strategyWith .transparentChangeAllowed
    s.modes false fromNU8 allPools twoTransparentPayments .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] ∧
      ({ s with accountTransparentChange? := none }).modes false fromNU8 allPools
        twoTransparentPayments .general (withoutNotes false) = [noChangeLast] ∧
      s.modes false fromNU8 allPools ironwoodPayment .general (withoutNotes false) =
        [ironwoodOne] := by
  decide

/-! ## Shielded change for transparent inputs alone -/

/-- With the policy `shieldChange`, transparent inputs alone and transparent payments alone, the
list has a change mode without a change output and then the shielded change. When the account can
receive change in no value pool, the list is the change mode without a change output alone. -/
example :
    let s := strategyWith .shieldChange
    s.modes false fromNU8 allPools twoTransparentPayments .general (withoutNotes false) =
        [noChangeThenIronwood, ironwoodOne] ∧
      s.modes false fromNU8 noPools twoTransparentPayments .general (withoutNotes false) =
        [noChangeLast] := by
  decide

/-- With the policy `shieldChange`, transparent inputs alone and a payment of 40,000 in Ironwood,
the list has the shielded change alone. When the account can receive change in no value pool, the
list is empty. -/
example :
    let s := strategyWith .shieldChange
    s.modes false fromNU8 allPools ironwoodPayment .general (withoutNotes false) = [ironwoodOne] ∧
      s.modes false fromNU8 noPools ironwoodPayment .general (withoutNotes false) = [] := by
  decide

/-- A payment of the value zero in a value pool is no shielded value. With such a payment in
Ironwood beside the transparent payments, the lists are those for the transparent payments alone. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    let po := { twoTransparentPayments with payments := Fun.update (fun _ => []) .ironwood [0] }
    po.paymentCount .ironwood = 1 ∧ po.NoShieldedValue ∧
      s.modes false fromNU8 allPools po .general (withoutNotes false) =
        s.modes false fromNU8 allPools twoTransparentPayments .general (withoutNotes false) := by
  cases policy <;> decide

/-! ## A change memo -/

/-- With a change memo, the list has the shielded change alone in every case, and it is empty when
the account can receive change in no value pool: with coinbase outputs as inputs, with a source
value pool, and with other transparent inputs alone, for every policy and with and without a payment
in a value pool. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    ∀ po ∈ [ironwoodPayment, twoTransparentPayments],
      ∀ src ∈ [coinbaseWith noPools, coinbaseWith (.single .orchard), .ofPools (.single .orchard),
        withoutNotes false, withoutNotes true],
        s.modes true fromNU8 allPools po .general src = [ironwoodOne] ∧
          s.modes true fromNU8 noPools po .general src = [] := by
  cases policy <;> decide

/-! ## The post-quantum change output -/

/-- When a source class holds post-quantum outputs, the transparent change output is the
post-quantum one: with transparent inputs alone and the two policies for transparent change, and
with a source value pool when the account can receive change in no value pool. -/
example :
    let pqMode : ChangeMode := .transparent pqChange
    let noChangeThenPq : ChangeMode := .noChangeOutput (some (.transparent pqChange))
    (strategyWith .transparentChangeFromTransparentInputs).modes false fromNU8 allPools
        ironwoodPayment .general (withoutNotes true) = [noChangeThenPq, pqMode] ∧
      (strategyWith .transparentChangeAllowed).modes false fromNU8 allPools twoTransparentPayments
        .general (withoutNotes true) = [noChangeThenPq, pqMode] ∧
      (strategyWith .shieldChange).modes false fromNU8 noPools ironwoodPayment .general
        { withoutNotes true with pools := .single .orchard } = [pqMode] := by
  decide

/-- The size and the size slot in `strategyWith` give the post-quantum change output `pqChange`, of
the kind `postQuantum`, by `PostQuantumChange.isPostQuantum_toTransparentChange`. The P2PKH change
output does not have that kind. -/
example (p : PostQuantumChange) :
    p.toTransparentChange.IsPostQuantum ∧ pqChange.IsPostQuantum ∧ ¬ p2pkhChange.IsPostQuantum ∧
      (strategyWith .shieldChange).transparentChange? (withoutNotes true) = some pqChange :=
  ⟨p.isPostQuantum_toTransparentChange, by decide⟩

/-- The two values of `ChangeStrategy.transparentChange?` for every change strategy, by
`ChangeStrategy.transparentChange?_of_postQuantum` and
`ChangeStrategy.transparentChange?_of_not_postQuantum`. -/
example (s : ChangeStrategy) :
    s.transparentChange? (withoutNotes true) =
        s.postQuantumChange?.map PostQuantumChange.toTransparentChange ∧
      s.transparentChange? (withoutNotes false) = s.accountTransparentChange? :=
  ⟨ChangeStrategy.transparentChange?_of_postQuantum rfl,
    ChangeStrategy.transparentChange?_of_not_postQuantum rfl⟩

/-- An account without a post-quantum change output. When a source class holds post-quantum outputs,
the list has no transparent change output, although the account has a P2PKH change output: it is a
change mode without a change output alone. -/
example :
    ({ strategyWith .transparentChangeFromTransparentInputs with
        postQuantumChange? := none }).modes false fromNU8 allPools ironwoodPayment .general
      (withoutNotes true) = [noChangeLast] := by
  decide

/-! ## The theorem of each case -/

/-- The list for a source class with coinbase outputs, by `ChangeStrategy.modes_of_coinbase`, for
every change strategy. -/
example (s : ChangeStrategy) (hasMemo : Bool) (k : AttemptKind) :
    s.modes hasMemo fromNU8 allPools ironwoodPayment k (coinbaseWith noPools) =
      baseListOf (!hasMemo && !decide (∃ x, noPools x = true))
        (s.shieldedChange fromNU8 allPools k (coinbaseWith noPools)) :=
  ChangeStrategy.modes_of_coinbase rfl

/-- The list for a source value pool, by `ChangeStrategy.modes_of_source_or_memo`, for every change
strategy, no change memo and an account that can receive change in no value pool: the
transparent change output. -/
example (s : ChangeStrategy) :
    s.modes false fromNU8 noPools ironwoodPayment .general (.ofPools (.single .orchard)) =
      baseListOf false (s.transparentChange (.ofPools (.single .orchard))) := by
  have h : ∃ x, (SourceSummary.ofPools (.single .orchard)).pools x = true := by decide
  have hnone : s.shieldedChange fromNU8 noPools .general (.ofPools (.single .orchard)) = [] :=
    congrArg (List.map Successor.shielded) (ChangeStrategy.changePools_general h (Or.inl rfl))
  rw [ChangeStrategy.modes_of_source_or_memo rfl (Or.inl h), ite_eq_left ⟨hnone, h, rfl⟩]

/-- The list for transparent inputs alone without a coinbase output and without a change memo, for a
change strategy with the policy `shieldChange`, by `ChangeStrategy.modes_of_no_source`: whether a
change mode without a change output comes first depends on the payments in the value pools. -/
example (s : ChangeStrategy) (hp : s.policy = .shieldChange) (po : Payouts) :
    s.modes false fromNU8 allPools po .general (withoutNotes false) =
      if po.NoShieldedValue then
        baseListOf true (s.shieldedChange fromNU8 allPools .general (withoutNotes false))
      else baseListOf false (s.shieldedChange fromNU8 allPools .general (withoutNotes false)) := by
  rw [ChangeStrategy.modes_of_no_source rfl (fun _ => rfl) rfl, hp,
    ite_eq_right (by decide), ite_eq_right fun h => nomatch h.1]

/-- The lists for transparent inputs alone without a coinbase output and without a change memo, by
the theorems of the four cases that depend on the policy and the payouts. -/
example (canReceive : PoolSet) :
    let src := withoutNotes false
    let transparent := strategyWith .transparentChangeFromTransparentInputs
    let allowed := strategyWith .transparentChangeAllowed
    let shield := strategyWith .shieldChange
    transparent.modes false fromNU8 canReceive ironwoodPayment .general src =
        baseListOf true (transparent.transparentChange src) ∧
      allowed.modes false fromNU8 canReceive twoTransparentPayments .general src =
        baseListOf true (allowed.transparentChange src) ∧
      shield.modes false fromNU8 canReceive twoTransparentPayments .general src =
        baseListOf true (shield.shieldedChange fromNU8 canReceive .general src) ∧
      allowed.modes false fromNU8 canReceive ironwoodPayment .general src =
        baseListOf false (allowed.shieldedChange fromNU8 canReceive .general src) :=
  ⟨ChangeStrategy.modes_of_fromTransparentInputs rfl (fun _ => rfl) rfl rfl,
    ChangeStrategy.modes_of_allowed rfl (fun _ => rfl) rfl rfl (by decide),
    ChangeStrategy.modes_of_noShieldedValue rfl (fun _ => rfl) rfl rfl (by decide),
    ChangeStrategy.modes_of_shieldedValue rfl (fun _ => rfl) rfl (by decide) (by decide)⟩

/-! ## The fixed context with the lists of a change strategy -/

/-- With another dust action, the lists of a change strategy stay the same, by
`SearchContext.withStrategy_withDustAction`. -/
example (s : ChangeStrategy) (action : DustAction) :
    ((requestSearch.withDustAction action).withStrategy s).listedModes =
      (requestSearch.withStrategy s).listedModes := by
  rw [SearchContext.withStrategy_withDustAction]
  rfl

end InputSelection.Examples.ChangeStrategyCases
