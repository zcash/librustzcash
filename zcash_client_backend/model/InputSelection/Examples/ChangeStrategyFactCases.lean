import InputSelection.ChangeStrategyFacts
import InputSelection.RequestProposal
import InputSelection.Examples.ChangeStrategyFixtures
import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.RequestFixtures

/-!
# Examples for the facts about the list of a change strategy

The theorems about the list of change modes of a change strategy instantiated; the closure states
from NU8 with a transaction that spends no note, for which the list has at most one shielded change
mode; and requests whose lists are those of a change strategy (`SearchContext.withStrategy`): the
guarantees, rule V3 for candidates without notes, a result for each policy, and a request of an
account without a shielded receiver, which has a result with transparent change unless the policy is
`shieldChange`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ChangeStrategyFactCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU6_3 fromNU8 allPools ironwoodPayment ironwoodOne orchardOne requestSearch payIronwood
    notesOf note zat)
open InputSelection.Examples.RequestFixtures (oneIronwood)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase pqSingle p2pkhChange p2pkhMode oneInput)
open InputSelection.Examples.NoChangeFixtures
  (noChangeSearch noChangeThenP2pkh noChangeThenIronwood)
open InputSelection.Examples.ChangeStrategyFixtures

/-! ## The facts about the list -/

/-- The value pools of the shielded change for the kind `general`, with Sapling and Ironwood open
and the notes of Orchard as the only source class, by `ChangeStrategy.of_mem_generalPools`,
`ChangeStrategy.of_mem_changePools`, `ChangeStrategy.nodup_generalPools` and
`ChangeStrategy.nodup_changePools`: each is open or Orchard, and each occurs once. -/
example (s : ChangeStrategy) :
    let src : SourceSummary := .ofPools (.single .orchard)
    (∀ x ∈ ChangeStrategy.generalPools fromNU6_3 allPools src,
        fromNU6_3 x = .notClosed ∨ src.OnlySource x) ∧
      (∀ x ∈ s.changePools fromNU6_3 allPools .general src,
        fromNU6_3 x = .notClosed ∨ src.pools x = true) ∧
      (ChangeStrategy.generalPools fromNU6_3 allPools src).Nodup ∧
      (s.changePools fromNU6_3 allPools .general src).Nodup :=
  ⟨fun _ h => (ChangeStrategy.of_mem_generalPools h).2,
    fun _ h => (ChangeStrategy.of_mem_changePools h).2.1,
    ChangeStrategy.nodup_generalPools _ _ _, s.nodup_changePools _ _ _ _⟩

/-- For a fallback value pool that is not Ironwood, and the notes of Orchard, in the first stage of
closure, as the only source class, the value pools of the shielded change have one of three forms,
by `ChangeStrategy.changePools_cases`. The first form is Orchard, and the second is Ironwood. The
third form needs the fallback value pool among the value pools of the second. -/
example (s : ChangeStrategy) (k : AttemptKind) (hs : s.fallbackPool ≠ .ironwood) :
    s.changePools fromNU8 allPools k (.ofPools (.single .orchard)) = [.orchard] ∨
      s.changePools fromNU8 allPools k (.ofPools (.single .orchard)) = [.ironwood] := by
  rcases s.changePools_cases fromNU8 allPools k (.ofPools (.single .orchard)) with h | h | ⟨h, _⟩
  · exact Or.inl h
  · exact Or.inr h
  · exact absurd (List.mem_singleton.mp h) hs

/-- With a change memo, a policy other than `requireTransparentChange`, and `startsWithoutChange`
`false`, the list of a change strategy has the shielded change modes alone, by
`ChangeStrategy.changeOutputs_of_coinbase_or_memo`. -/
example (s : ChangeStrategy) (hp : s.policy ≠ .requireTransparentChange) (k : AttemptKind)
    (src : SourceSummary) :
    s.modes false true fromNU8 allPools k src =
      baseListOf false (s.shieldedChange fromNU8 allPools k src) :=
  congrArg (baseListOf false) (ChangeStrategy.changeOutputs_of_coinbase_or_memo hp (Or.inr rfl))

/-- Every list of every change strategy is a list without splits, with its successors, and has each
change output once, by `ChangeStrategy.baseList_modes` and `ChangeStrategy.changeOutputs_nodup`. -/
example (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (k : AttemptKind)
    (src : SourceSummary) :
    BaseList (s.modes startsWithoutChange hasMemo fromNU8 allPools k src) ∧
      (s.changeOutputs hasMemo fromNU8 allPools k src).Nodup :=
  ⟨s.baseList_modes _ _ _ _ _ _, (s.changeOutputs_nodup _ _ _ _ _).1⟩

/-- The shielded change goes to one of the value pools of `ChangeStrategy.changePools`, to a value
pool in which the account can receive change, and to an open value pool or a source value pool, by
`ChangeStrategy.mem_changePools_of_mem_modes`, `ChangeStrategy.canReceive_of_mem_modes` and
`ChangeStrategy.open_or_source_of_mem_modes`. -/
example (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) (m : ChangeMode) (x : Pool)
    (hm : m ∈ s.modes startsWithoutChange hasMemo fromNU8 canReceive k src)
    (hx : changePool m.destination = some x) :
    x ∈ s.changePools fromNU8 canReceive k src ∧ canReceive x = true ∧
      (fromNU8 x = .notClosed ∨ src.pools x = true) :=
  ⟨ChangeStrategy.mem_changePools_of_mem_modes hm hx, ChangeStrategy.canReceive_of_mem_modes hm hx,
    ChangeStrategy.open_or_source_of_mem_modes hm hx⟩

/-- From NU8, no list has change in Orchard for a transaction in which the wallet spends a
transparent output, or a note of another value pool, by `ChangeStrategy.onlySource_of_mem_modes`:
for every change strategy, every set of value pools in which the account can receive change, and
both kinds of attempt. -/
example (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary)
    (h : src.transparent = true ∨ src.pools .ironwood = true ∨ src.pools .sapling = true) :
    orchardOne ∉ s.modes startsWithoutChange hasMemo fromNU8 canReceive k src := fun hm => by
  obtain ⟨hpools, htransparent⟩ := ChangeStrategy.onlySource_of_mem_modes hm rfl rfl
  rw [hpools, htransparent] at h
  exact absurd h (by decide)

/-- With a change memo and `startsWithoutChange` `false`, every listed change mode has a change
output that is shielded, by `ChangeStrategy.hasChangeOutput_of_not_startsWithoutChange` and
`ChangeStrategy.transparentOutputSizes_of_mem_modes`, for every set of value pools in which the
account can receive change. -/
example (s : ChangeStrategy) (canReceive : PoolSet) (k : AttemptKind) (src : SourceSummary) :
    ∀ m ∈ s.modes false true fromNU8 canReceive k src,
      m.HasChangeOutput ∧ m.transparentOutputSizes = [] :=
  fun _ hm => ⟨ChangeStrategy.hasChangeOutput_of_not_startsWithoutChange rfl hm,
    ChangeStrategy.transparentOutputSizes_of_mem_modes (Or.inl rfl) hm⟩

/-- With the policy `shieldChange`, the change outputs of every list are the shielded change, and no
change mode of a list has a transparent change output, by
`ChangeStrategy.changeOutputs_of_shieldChange` and
`ChangeStrategy.transparentOutputSizes_of_mem_modes`. The statement holds for all closure states,
every set of value pools in which the account can receive change, both kinds of attempt and all
sources, with and without a change memo. -/
example (s : ChangeStrategy) (hp : s.policy = .shieldChange) (startsWithoutChange hasMemo : Bool)
    (closures : PoolClosures) (canReceive : PoolSet) (k : AttemptKind)
    (src : SourceSummary) :
    s.changeOutputs hasMemo closures canReceive k src =
        s.shieldedChange closures canReceive k src ∧
      ∀ m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src,
        m.transparentOutputSizes = [] :=
  ⟨ChangeStrategy.changeOutputs_of_shieldChange hp, fun _ hm =>
    ChangeStrategy.transparentOutputSizes_of_mem_modes (.inr (.inr hp)) hm⟩

/-- With the policy `requireTransparentChange`, no change mode of a list has shielded change, and
the list is empty with a change memo and `startsWithoutChange` `false`, by
`ChangeStrategy.changePool_eq_none_of_mem_modes` and
`ChangeStrategy.modes_eq_nil_of_requireTransparentChange`. The statement holds for all closure
states, every set of value pools in which the account can receive change, both kinds of attempt and
all sources. -/
example (s : ChangeStrategy) (hp : s.policy = .requireTransparentChange)
    (startsWithoutChange hasMemo : Bool) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    (∀ m ∈ s.modes startsWithoutChange hasMemo closures canReceive k src,
        changePool m.destination = none) ∧
      s.modes false true closures canReceive k src = [] :=
  ⟨fun _ hm => ChangeStrategy.changePool_eq_none_of_mem_modes hp hm,
    ChangeStrategy.modes_eq_nil_of_requireTransparentChange hp rfl rfl⟩

/-- With the policy `transparentChangeAllowed`, no list has a transparent change output when the
account can receive change in Ironwood from NU8, by
`ChangeStrategy.shieldedChange_eq_nil_of_mem_modes` and `ChangeStrategy.shieldedChange_eq_nil_iff`:
for every such change strategy, with and without a change memo, and for all sources. -/
example (s : ChangeStrategy) (hp : s.policy = .transparentChangeAllowed)
    (startsWithoutChange hasMemo : Bool)
    (canReceive : PoolSet) (hrecv : canReceive .ironwood = true) (src : SourceSummary)
    (o : TransparentChange) :
    .transparent o ∉ s.modes startsWithoutChange hasMemo fromNU8 canReceive .general src :=
  fun hm =>
  (((ChangeStrategy.shieldedChange_eq_nil_iff s fromNU8 canReceive src).mp
    (ChangeStrategy.shieldedChange_eq_nil_of_mem_modes hp hm)) .ironwood hrecv).1 rfl

/-- When `startsWithoutChange` is `true`, the list starts with a change mode without a change
output, for every change strategy, with and without a change memo, for all closure states and all
sources, by `ChangeStrategy.modes_of_startsWithoutChange`. -/
example (s : ChangeStrategy) (hasMemo : Bool) (closures : PoolClosures) (canReceive : PoolSet)
    (k : AttemptKind) (src : SourceSummary) :
    ((s.modes true hasMemo closures canReceive k src).head?.map fun m => decide m.HasChangeOutput) =
      some false := by
  rw [ChangeStrategy.modes_of_startsWithoutChange]
  rfl

/-- With a source class with post-quantum outputs, no list of a change strategy has the P2PKH change
output, as a change mode or as a successor, by `ChangeStrategy.isPostQuantum_of_mem_modes` and
`SuccessorsFollow.head?_eq`: for every change strategy, all closure states, every set of value pools
in which the account can receive change, both kinds of attempt, and all other sources. -/
example (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (closures : PoolClosures)
    (canReceive : PoolSet) (k : AttemptKind) (U : PoolSet) (transparent coinbase : Bool) :
    let modes := s.modes startsWithoutChange hasMemo closures canReceive k
      ⟨U, transparent, coinbase, true⟩
    p2pkhMode ∉ modes ∧ noChangeThenP2pkh ∉ modes := by
  intro modes
  have hmode : p2pkhMode ∉ modes :=
    fun hm => absurd (ChangeStrategy.isPostQuantum_of_mem_modes rfl hm) (by decide)
  refine ⟨hmode, fun hm => hmode ?_⟩
  obtain ⟨pre, post, h⟩ := List.append_of_mem hm
  have hhead := (s.baseList_modes _ _ closures canReceive k _).successorsFollow.head?_eq h
    (s := .transparent p2pkhChange) rfl
  rw [h]
  exact List.mem_append_right pre (List.mem_cons_of_mem _ (List.mem_of_mem_head? hhead))

/-! ## A transaction that spends no note, from NU8 -/

/-- From NU8, only Ironwood is open. For a transaction that spends no note, all shielded change of a
list goes to one value pool, by `ChangeStrategy.changePool_eq_of_mem_modes`, for every change
strategy and transparent inputs of every kind. -/
example (s : ChangeStrategy) (startsWithoutChange hasMemo : Bool) (canReceive : PoolSet)
    (k : AttemptKind) (coinbase postQuantum : Bool) (m m' : ChangeMode) (x y : Pool)
    (hm : m ∈ s.modes startsWithoutChange hasMemo fromNU8 canReceive k
      ⟨noPools, true, coinbase, postQuantum⟩)
    (hm' : m' ∈ s.modes startsWithoutChange hasMemo fromNU8 canReceive k
      ⟨noPools, true, coinbase, postQuantum⟩)
    (hx : changePool m.destination = some x) (hy : changePool m'.destination = some y) : x = y :=
  ChangeStrategy.changePool_eq_of_mem_modes (fun _ => rfl) (by decide) hm hm' hx hy

/-- From NU8, the list for a transaction that spends no note has at most one shielded change mode,
for every policy, both values of `startsWithoutChange`, with and without a change memo, and
transparent inputs of every kind. The account can receive change in every value pool. From NU6.3,
with Sapling and Ironwood open, the list can have two. -/
example (policy : TransparentChangePolicy)
    (startsWithoutChange hasMemo coinbase postQuantum : Bool) :
    ((strategyWith policy).modes startsWithoutChange hasMemo fromNU8 allPools .general
        ⟨noPools, true, coinbase, postQuantum⟩).countP
          (fun m => decide m.IsOneShieldedOutput) ≤ 1 ∧
      ((strategyWith .shieldChange).modes true false fromNU6_3 allPools .general
        (withoutNotes false)).countP (fun m => decide m.IsOneShieldedOutput) = 2 := by
  cases policy <;> cases startsWithoutChange <;> cases hasMemo <;> cases coinbase <;>
    cases postQuantum <;> decide

/-! ## The attempt in the value pool of the payments -/

/-- The lists for the kind `paymentPool` and the notes of Ironwood, by
`ChangeStrategy.modes_paymentPool_of_canReceive` and
`ChangeStrategy.modes_paymentPool_of_not_canReceive`, for every change strategy whose policy is not
`requireTransparentChange`. When the account can receive change in Ironwood, the change is there.
When `startsWithoutChange` is `true`, a change mode without a change output comes before it. -/
example (s : ChangeStrategy) (hp : s.policy ≠ .requireTransparentChange)
    (startsWithoutChange hasMemo : Bool) :
    s.modes true false fromNU8 allPools .paymentPool (.ofPools (.single .ironwood)) =
        [noChangeThenIronwood, ironwoodOne] ∧
      s.modes false true fromNU8 allPools .paymentPool (.ofPools (.single .ironwood)) =
        [ironwoodOne] ∧
      s.modes startsWithoutChange hasMemo fromNU8 noPools .paymentPool
          (.ofPools (.single .ironwood)) =
        s.modes startsWithoutChange hasMemo fromNU8 noPools .general
          (.ofPools (.single .ironwood)) :=
  ⟨ChangeStrategy.modes_paymentPool_of_canReceive hp rfl,
    ChangeStrategy.modes_paymentPool_of_canReceive hp rfl,
    ChangeStrategy.modes_paymentPool_of_not_canReceive rfl⟩

/-! ## Requests with the lists of a change strategy -/

/-- The fixed context `requestSearch` with the lists of a change strategy has the guarantees, by
`SearchContext.guarantees_withStrategy`, for every change strategy. -/
theorem requestSearch_withStrategy_guarantees (s : ChangeStrategy) :
    (requestSearch.withStrategy s).Guarantees :=
  SearchContext.guarantees_withStrategy s (by decide) (by decide) (by decide) (by decide)

/-- The fixed context `noChangeSearch` with the policy dust threshold 1,000 and the lists of the
change strategy with the policy `policy`. The account can receive shielded change in no value pool,
and the request has two transparent payments and no change memo. -/
def transparentSearch (policy : TransparentChangePolicy) : SearchContext :=
  (noChangeSearch .reject 1_000).withStrategy (strategyWith policy)

/-- Rule V3 for a candidate without notes. With the policy `transparentChangeAllowed`, and an
account that can receive shielded change in no value pool, rule V3 holds for the P2PKH change output
with a P2PKH input. It does not hold with a P2PKH coinbase input. The two candidates have the same
source value pools. -/
example (k : AttemptKind) :
    let ctx := (transparentSearch .transparentChangeAllowed).ruleContext k
    RuleV3 ctx (oneInput p2pkh 60_000) p2pkhMode ∧
      ¬ RuleV3 ctx (oneInput p2pkhCoinbase 60_000) p2pkhMode ∧
      (oneInput p2pkh 60_000).sources = (oneInput p2pkhCoinbase 60_000).sources := by
  cases k <;> decide

/-- With one post-quantum input and no note, rule V3 holds for the P2PKH change output with no
change strategy, by `ChangeStrategy.isPostQuantum_of_mem_modes`. The fixed context has the
guarantees for every change strategy. -/
example (s : ChangeStrategy) (k : AttemptKind) :
    (requestSearch.withStrategy s).Guarantees ∧
      ¬ RuleV3 ((requestSearch.withStrategy s).ruleContext k) (oneInput pqSingle 60_000)
        p2pkhMode :=
  ⟨requestSearch_withStrategy_guarantees s, fun h =>
    have hm : p2pkhMode ∈ s.modes _ requestSearch.settings.hasMemo _ _ k
        (oneInput pqSingle 60_000).sourceSummary := h
    absurd (ChangeStrategy.isPostQuantum_of_mem_modes (by decide) hm) (by decide)⟩

/-- A result with the lists of a change strategy, for every policy. The Ironwood note of 60,000 pays
the payment of 40,000 in Ironwood and the fee 10,000, and the change is worth 10,000. With the
policy `requireTransparentChange`, the change is P2PKH change. With the two other policies, it goes
to Ironwood. -/
example (policy : TransparentChangePolicy) :
    (requestSearch.withStrategy (strategyWith policy)).proposeRequest (oneIronwood 60_000)
        (fun _ => none) none =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 60_000 0]
          changeMode := if policy = .requireTransparentChange then p2pkhMode else ironwoodOne
          balance := { changeValues := [zat 10_000], feePaid := zat 10_000 } }) := by
  cases policy <;> decide

/-- A request of an account that can receive shielded change in no value pool, and has a P2PKH
receiver. The request has one payment of 40,000 in Ironwood, and the Ironwood note of 48,000 covers
the payment and the mode fee. With a policy other than `shieldChange`, the transaction has two
logical actions in Ironwood and one transparent output action. So the mode fee is 3,000, and the
P2PKH change output is worth 5,000. With the policy `shieldChange`, the change strategy lists a
change mode without a change output alone. The mode fee is then 2,000, and the surplus 6,000 has no
destination. The value in the report is `false`: the list has no change output. -/
example (policy : TransparentChangePolicy) :
    let sc := ({ noChangeSearch .reject 1_000 with payouts := ironwoodPayment }).withStrategy
      (strategyWith policy)
    sc.proposeRequest (oneIronwood 48_000) (fun _ => none) none =
      if policy = .shieldChange then
        .ok (.failure (some (.surplusHasNoDestination (zat 6_000) false)))
      else .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 48_000 0], changeMode := p2pkhMode
          balance := { changeValues := [zat 5_000], feePaid := zat 3_000 } }) := by
  cases policy <;> decide

/-- With a change memo, the same request fails a check: the change strategy lists no change mode for
any potential attempt, because the account can receive shielded change in no value pool. -/
example (policy : TransparentChangePolicy) :
    let sc := { (noChangeSearch .reject 1_000).withMemo true with payouts := ironwoodPayment }
    (sc.withStrategy (strategyWith policy)).checkError? = some .noPotentialChangeMode := by
  cases policy <;> decide

end InputSelection.Examples.ChangeStrategyFactCases
