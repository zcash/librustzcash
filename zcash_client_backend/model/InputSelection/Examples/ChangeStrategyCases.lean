import InputSelection.ChangeStrategy
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.ChangeStrategyFixtures

/-!
# Examples for the list of change modes of a change strategy

The value pools of the shielded change for both kinds of attempt and without a source value pool;
these value pools for each closure state of one value pool, whose notes are the only source class,
or a source class beside another value pool or beside a transparent input of each kind; the list of
change modes for each case of `ChangeStrategy.changeOutputs`, without a change memo, with the lists
that are a change mode without a change output alone; the list with a change memo in each case, also
without a change mode; the post-quantum change output; the theorem of each case instantiated; and
the fixed context with the lists of a change strategy for another dust action.

Most examples have the closure states `fromNU8`: Sapling and Orchard are in the first stage of
closure, and Ironwood is open. The change strategies are those of `strategyWith`, with the fallback
value pool Sapling.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ChangeStrategyCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 fromNU6_3 fromNU8 allPools onlyPool ironwoodOne orchardOne saplingOne
    requestSearch)
open InputSelection.Examples.TransparentFixtures
  (p2pkhChange p2pkhMode pqChange)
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

/-- An attempt of the kind `general` with the notes of Orchard as its only source class. Orchard is
in the first stage of closure. When the account can receive change in every value pool, the change
goes to Ironwood, the only open value pool. When the account can receive change only in Orchard, the
change goes to Orchard. When it can receive change only in Sapling, which is in the first stage of
closure and no source value pool, there is no value pool for the change. -/
example :
    let s := strategyWith .shieldChange
    let src : SourceSummary := .ofPools (.single .orchard)
    s.changePools fromNU8 allPools .general src = [.ironwood] ∧
      s.changePools fromNU8 (onlyPool .orchard) .general src = [.orchard] ∧
      s.changePools fromNU8 (onlyPool .sapling) .general src = [] := by
  decide

/-- An attempt of the kind `paymentPool` with the source value pool Sapling, when Sapling and
Ironwood are open. The change goes to Sapling alone when the account can receive change there.
When it cannot, the value pools are those of an attempt of the kind `general`. -/
example :
    let s := strategyWith .shieldChange
    let src : SourceSummary := .ofPools (.single .sapling)
    s.changePools fromNU6_3 allPools .paymentPool src = [.sapling] ∧
      s.changePools fromNU6_3 allPools .general src = [.ironwood, .sapling] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .paymentPool src = [.ironwood] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .general src = [.ironwood] := by
  decide

/-- Without a source value pool, the fallback value pool Sapling comes first when it is open and the
account can receive change there. It has no place in the list when it is closed, and when the
account cannot receive change there. -/
example (k : AttemptKind) :
    let s := strategyWith .shieldChange
    let src := withoutNotes false
    s.changePools fromNU6_3 allPools k src = [.sapling, .ironwood] ∧
      s.changePools fromNU8 allPools k src = [.ironwood] ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) k src = [.ironwood] := by
  cases k <;> decide

/-- The theorems about the parts of `ChangeStrategy.changePools`, for every change strategy `s`: the
kind `paymentPool` with a receiver in the source value pool, and without one; the fallback value
pool in the list, and not in the list. -/
example (s : ChangeStrategy) (hs : s.fallbackPool = .sapling) :
    let src : SourceSummary := .ofPools (.single .sapling)
    s.changePools fromNU6_3 allPools .paymentPool src =
        ChangeStrategy.sourcePools fromNU6_3 allPools src ∧
      s.changePools fromNU6_3 (onlyPool .ironwood) .paymentPool src =
        ChangeStrategy.generalPools fromNU6_3 (onlyPool .ironwood) src ∧
      s.changePools fromNU6_3 allPools .general (withoutNotes false) =
        s.fallbackPool ::
          (ChangeStrategy.generalPools fromNU6_3 allPools (withoutNotes false)).erase
            s.fallbackPool ∧
      s.changePools fromNU8 allPools .general (withoutNotes false) =
        ChangeStrategy.generalPools fromNU8 allPools (withoutNotes false) :=
  ⟨ChangeStrategy.changePools_paymentPool (by decide),
    ChangeStrategy.changePools_general (by decide) (Or.inr (by decide)),
    ChangeStrategy.changePools_of_fallback (by decide) (by rw [hs]; decide),
    ChangeStrategy.changePools_of_no_fallback (by decide) (by rw [hs]; decide)⟩

/-- The two values of `ChangeStrategy.generalPools`, by `ChangeStrategy.generalPools_of_open` and
`ChangeStrategy.generalPools_of_no_open`. -/
example (src : SourceSummary) :
    ChangeStrategy.generalPools fromNU8 allPools src =
        PoolClosures.poolsIn fromNU8 .notClosed allPools ∧
      ChangeStrategy.generalPools fromNU8 (onlyPool .orchard) src =
        PoolClosures.poolsIn fromNU8 .firstStage
          fun x => decide (src.OnlySource x) && onlyPool .orchard x :=
  ⟨ChangeStrategy.generalPools_of_open (by decide) src,
    ChangeStrategy.generalPools_of_no_open (by decide) src⟩

/-! ## Each closure state of a source value pool -/

/-- The closure states in which Orchard has the state `state`, Sapling is in the first stage of
closure, and Ironwood is open. -/
def orchardIn (state : Closure) : PoolClosures
  | .sapling => .firstStage
  | .orchard => state
  | .ironwood => .notClosed

/-- The value pools of the shielded change for the kind `general`, for each closure state of
Orchard, when the account can receive change in Orchard alone. The three cases are: the notes of
Orchard are the only source class; Ironwood is a source value pool beside Orchard; and a transparent
input of the class `t` is beside the notes of Orchard, for every class `t`, legacy or post-quantum,
with and without the coinbase status. When Orchard is open, the change goes to Orchard in each case.
When Orchard is in the first stage of closure, the change goes to Orchard only in the first case. In
the two other states, there is no value pool for the change. -/
example (state : Closure) :
    let pools := fun src =>
      (strategyWith .shieldChange).changePools (orchardIn state) (onlyPool .orchard) .general src
    pools (.ofPools (.single .orchard)) =
        (if state = .notClosed ∨ state = .firstStage then [.orchard] else []) ∧
      pools (.ofPools (.ofBools false true true)) =
        (if state = .notClosed then [.orchard] else []) ∧
      ∀ t ∈ TransparentClass.all, pools (besideInput (.single .orchard) t) =
        (if state = .notClosed then [.orchard] else []) := by
  cases state <;> decide

/-- The same three cases for the kind `paymentPool`, for the first two closure states of Orchard.
When the account can receive change in Orchard alone, the value pools are those for the kind
`general`. When the account can receive change in every value pool, an open Orchard comes alone in
the first case, and so does Orchard in the first stage of closure. Beside another source class,
Orchard in the first stage of closure is not in the list, and the change goes to Ironwood, the open
value pool. An open Orchard stays in the list beside another source class. -/
example :
    let pools := fun state canReceive src =>
      (strategyWith .shieldChange).changePools (orchardIn state) canReceive .paymentPool src
    let withIronwood : SourceSummary := .ofPools (.ofBools false true true)
    (∀ state ∈ [Closure.notClosed, .firstStage], ∀ canReceive ∈ [onlyPool .orchard, allPools],
        pools state canReceive (.ofPools (.single .orchard)) = [.orchard]) ∧
      pools .notClosed (onlyPool .orchard) withIronwood = [.orchard] ∧
      pools .firstStage (onlyPool .orchard) withIronwood = [] ∧
      pools .notClosed allPools withIronwood = [.orchard, .ironwood] ∧
      pools .firstStage allPools withIronwood = [.ironwood] ∧
      ∀ t ∈ TransparentClass.all,
        pools .notClosed (onlyPool .orchard) (besideInput (.single .orchard) t) = [.orchard] ∧
        pools .firstStage (onlyPool .orchard) (besideInput (.single .orchard) t) = [] ∧
        pools .notClosed allPools (besideInput (.single .orchard) t) = [.orchard] ∧
        pools .firstStage allPools (besideInput (.single .orchard) t) = [.ironwood] := by
  decide

/-- The source value pools that can hold the shielded change, by
`ChangeStrategy.mem_sourcePools_iff`: Sapling, in the first stage of closure from NU8, is one of
them for a source summary `src` with the source value pool Sapling exactly when the notes of Sapling
are the only source class. -/
example (src : SourceSummary) (h : src.pools .sapling = true) :
    .sapling ∈ ChangeStrategy.sourcePools fromNU8 allPools src ↔ src.OnlySource .sapling :=
  ChangeStrategy.mem_sourcePools_iff.trans
    ⟨fun ⟨_, _, honly⟩ => honly rfl, fun honly => ⟨h, rfl, fun _ => honly⟩⟩

/-- The list starts with a change mode without a change output exactly when `startsWithoutChange` is
`true`, with and without a change memo. The wallet spends one P2PKH output, and the policy is
`requireTransparentChange`, so the list has the P2PKH change output exactly without a change memo.
-/
example :
    let modes := fun startsWithoutChange hasMemo =>
      (strategyWith .requireTransparentChange).modes startsWithoutChange hasMemo fromNU8 allPools
        .general (withoutNotes false)
    modes true false = [noChangeThenP2pkh, p2pkhMode] ∧ modes false false = [p2pkhMode] ∧
      modes true true = [noChangeLast] ∧ modes false true = [] := by
  decide

/-! ## A source class with coinbase outputs -/

/-- With coinbase outputs as inputs, with and without a source value pool, the list has a change
mode without a change output first. The shielded change follows when the account can receive change,
with a policy other than `requireTransparentChange`. With that policy, and for an account that can
receive change in no value pool, the list is the first change mode alone, without a successor. No
list has the P2PKH change output, although the account has one. The list is defined for every source
summary. No attempt of a payment with the policy `requireTransparentChange` has a source class with
coinbase outputs. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    ∀ U ∈ [noPools, .single .orchard],
      s.modes true false fromNU8 allPools .general (coinbaseWith U) =
          (if policy = .requireTransparentChange then [noChangeLast]
          else [noChangeThenIronwood, ironwoodOne]) ∧
        s.modes true false fromNU8 noPools .general (coinbaseWith U) = [noChangeLast] := by
  cases policy <;> decide

/-! ## A source value pool -/

/-- With notes of Orchard and no transparent input, for every policy. The list has a change mode
without a change output first. With the policy `requireTransparentChange`, the P2PKH change output
follows, also when the account can receive change in a value pool. With the two other policies, the
shielded change follows when the account can receive change in a value pool. When it cannot, the
P2PKH change output follows with the policy `transparentChangeAllowed`, and nothing follows with the
policy `shieldChange`. For an account without a transparent change output either, the list is the
first change mode alone for every policy. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    let src : SourceSummary := .ofPools (.single .orchard)
    let p2pkhList := [noChangeThenP2pkh, p2pkhMode]
    s.modes true false fromNU8 allPools .general src =
        (if policy = .requireTransparentChange then p2pkhList
        else [noChangeThenIronwood, ironwoodOne]) ∧
      s.modes true false fromNU8 (onlyPool .orchard) .general src =
        (if policy = .requireTransparentChange then p2pkhList
        else [.noChangeOutput (some (.shielded .orchard)), orchardOne]) ∧
      s.modes true false fromNU8 noPools .general src =
        (if policy = .shieldChange then [noChangeLast] else p2pkhList) ∧
      ({ s with accountTransparentChange? := none }).modes true false fromNU8 noPools .general src =
        [noChangeLast] := by
  cases policy <;> decide

/-- Between NU5 and NU6.3, with every value pool that is active open, the list has more than one
shielded change mode, the last value pool of the pool order first. The first of them is the
successor of the change mode without a change output. -/
example :
    (strategyWith .shieldChange).modes true false fromNU5UntilNU6_3
        (PoolSet.ofBools true true false) .general (.ofPools (.single .orchard)) =
        [.noChangeOutput (some (.shielded .orchard)), orchardOne, saplingOne] := by
  decide

/-! ## Transparent change by the policy -/

/-- With the policy `requireTransparentChange` and transparent inputs alone, the list has a change
mode without a change output and then the P2PKH change output, although the account can receive
change in every value pool. When the account has no transparent change output, the list is the
change mode without a change output alone. -/
example :
    let s := strategyWith .requireTransparentChange
    s.modes true false fromNU8 allPools .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] ∧
      ({ s with accountTransparentChange? := none }).modes true false fromNU8 allPools .general
        (withoutNotes false) = [noChangeLast] := by
  decide

/-- With the policy `transparentChangeAllowed` and transparent inputs alone, the list has a change
mode without a change output first. The shielded change follows when the account can receive change
in every value pool. When the account can receive change in no value pool, the P2PKH change output
follows. When it has no transparent change output either, the list is the change mode without a
change output alone. -/
example :
    let s := strategyWith .transparentChangeAllowed
    s.modes true false fromNU8 allPools .general (withoutNotes false) =
        [noChangeThenIronwood, ironwoodOne] ∧
      s.modes true false fromNU8 noPools .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] ∧
      ({ s with accountTransparentChange? := none }).modes true false fromNU8 noPools .general
        (withoutNotes false) = [noChangeLast] := by
  decide

/-- A value pool in the first stage of closure, with the policy `transparentChangeAllowed`. The
account can receive change in Orchard alone. When the wallet spends Orchard notes alone, the list
has Orchard change. When the wallet spends an Orchard note and a transparent output, the notes of
Orchard are not the only source class, and the list has the P2PKH change output. The same holds when
the wallet spends the transparent output alone. -/
example :
    let s := strategyWith .transparentChangeAllowed
    s.modes true false fromNU8 (onlyPool .orchard) .general (.ofPools (.single .orchard)) =
        [.noChangeOutput (some (.shielded .orchard)), orchardOne] ∧
      s.modes true false fromNU8 (onlyPool .orchard) .general
          { withoutNotes false with pools := .single .orchard } =
        [noChangeThenP2pkh, p2pkhMode] ∧
      s.modes true false fromNU8 (onlyPool .orchard) .general (withoutNotes false) =
        [noChangeThenP2pkh, p2pkhMode] := by
  decide

/-! ## Shielded change for transparent inputs alone -/

/-- With the policy `shieldChange` and transparent inputs alone, the list has a change mode without
a change output and then the shielded change. When the account can receive change in no value pool,
the list is the change mode without a change output alone. -/
example :
    let s := strategyWith .shieldChange
    s.modes true false fromNU8 allPools .general (withoutNotes false) =
        [noChangeThenIronwood, ironwoodOne] ∧
      s.modes true false fromNU8 noPools .general (withoutNotes false) =
        [noChangeLast] := by
  decide

/-! ## A change memo -/

/-- With a change memo, the list has the shielded change alone, and it is empty when the account can
receive change in no value pool. With the policy `requireTransparentChange`, it is always empty.
This holds with coinbase outputs as inputs, with a source value pool, and with other transparent
inputs alone. -/
example (policy : TransparentChangePolicy) :
    let s := strategyWith policy
    ∀ src ∈ [coinbaseWith noPools, coinbaseWith (.single .orchard), .ofPools (.single .orchard),
        withoutNotes false, withoutNotes true],
        s.modes false true fromNU8 allPools .general src =
            (if policy = .requireTransparentChange then [] else [ironwoodOne]) ∧
          s.modes false true fromNU8 noPools .general src = [] := by
  cases policy <;> decide

/-! ## The post-quantum change output -/

/-- When a source class holds post-quantum outputs, the transparent change output is the
post-quantum one: with transparent inputs alone and the policy `requireTransparentChange`, and with
the policy `transparentChangeAllowed`, with and without a source value pool, when the account can
receive change in no value pool. With the policy `shieldChange`, the last list is a change mode
without a change output alone. -/
example :
    let pqMode : ChangeMode := .transparent pqChange
    let noChangeThenPq : ChangeMode := .noChangeOutput (some (.transparent pqChange))
    (strategyWith .requireTransparentChange).modes true false fromNU8 allPools
        .general (withoutNotes true) = [noChangeThenPq, pqMode] ∧
      (strategyWith .transparentChangeAllowed).modes true false fromNU8 noPools .general
        (withoutNotes true) = [noChangeThenPq, pqMode] ∧
      (strategyWith .transparentChangeAllowed).modes true false fromNU8 noPools .general
        { withoutNotes true with pools := .single .orchard } = [noChangeThenPq, pqMode] ∧
      (strategyWith .shieldChange).modes true false fromNU8 noPools .general
        { withoutNotes true with pools := .single .orchard } = [noChangeLast] := by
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
    ({ strategyWith .requireTransparentChange with
        postQuantumChange? := none }).modes true false fromNU8 allPools .general
      (withoutNotes true) = [noChangeLast] := by
  decide

/-! ## The theorem of each case -/

/-- The change outputs of the list for a source class with coinbase outputs, and for a change memo,
by `ChangeStrategy.changeOutputs_of_coinbase_or_memo`: the shielded change, for every change
strategy whose policy is not `requireTransparentChange`. -/
example (s : ChangeStrategy) (hp : s.policy ≠ .requireTransparentChange) (hasMemo : Bool)
    (k : AttemptKind) (src : SourceSummary) :
    s.changeOutputs hasMemo fromNU8 allPools k (coinbaseWith noPools) =
        s.shieldedChange fromNU8 allPools k (coinbaseWith noPools) ∧
      s.changeOutputs true fromNU8 allPools k src = s.shieldedChange fromNU8 allPools k src :=
  ⟨ChangeStrategy.changeOutputs_of_coinbase_or_memo hp (Or.inl rfl),
    ChangeStrategy.changeOutputs_of_coinbase_or_memo hp (Or.inr rfl)⟩

/-- The transparent change output that a transaction can have, for every change strategy, by
`ChangeStrategy.transparentChange_of_coinbase_or_memo` and
`ChangeStrategy.transparentChange_of_not_coinbase`, in three cases. For one source summary with
coinbase outputs, there is none. With a change memo, there is none for every source summary. Without
a change memo, and without notes, coinbase outputs and post-quantum outputs among the sources, it is
the output `accountTransparentChange?`, when the account has one. -/
example (s : ChangeStrategy) (hasMemo : Bool) (src : SourceSummary) :
    s.transparentChange hasMemo (coinbaseWith noPools) = [] ∧ s.transparentChange true src = [] ∧
      s.transparentChange false (withoutNotes false) =
        s.accountTransparentChange?.toList.map .transparent :=
  ⟨ChangeStrategy.transparentChange_of_coinbase_or_memo (Or.inl rfl),
    ChangeStrategy.transparentChange_of_coinbase_or_memo (Or.inr rfl),
    ChangeStrategy.transparentChange_of_not_coinbase rfl⟩

/-- The change outputs of the list for each policy, for every change strategy, all closure states
and all sources, by `ChangeStrategy.changeOutputs_of_shieldChange`,
`ChangeStrategy.changeOutputs_of_transparentChangeAllowed` and
`ChangeStrategy.changeOutputs_of_requireTransparentChange`. -/
example (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    let shielded := s.shieldedChange closures canReceive k src
    let transparent := s.transparentChange hasMemo src
    let outputs := s.changeOutputs hasMemo closures canReceive k src
    (s.policy = .shieldChange → outputs = shielded) ∧
      (s.policy = .transparentChangeAllowed →
        outputs = if shielded = [] then transparent else shielded) ∧
      (s.policy = .requireTransparentChange → outputs = transparent) :=
  ⟨ChangeStrategy.changeOutputs_of_shieldChange,
    ChangeStrategy.changeOutputs_of_transparentChangeAllowed,
    ChangeStrategy.changeOutputs_of_requireTransparentChange⟩

/-! ## The fixed context with the lists of a change strategy -/

/-- With another dust action, the lists of a change strategy stay the same, by
`SearchContext.withStrategy_withDustAction`. -/
example (s : ChangeStrategy) (action : DustAction) :
    ((requestSearch.withDustAction action).withStrategy s).listedModes =
      (requestSearch.withStrategy s).listedModes := by
  rw [SearchContext.withStrategy_withDustAction]
  rfl

end InputSelection.Examples.ChangeStrategyCases
