import InputSelection.AttemptFacts
import InputSelection.ChangeStrategy
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the attempts of a search

A fixed context with the closure states from NU8 (`nu8Search`) and one with the closure states
from NU5 until NU6.3 (`untilNU6_3Search`), each with its guarantees; limits under which Ironwood has
the cap 0 (`noIronwoodLimits`); note lists written out by their counts for each lock class
(`listsOf`, `oneCounts`, `twoCounts`, `threeCounts`); and the attempts of each kind
(`paymentAttempt`, `generalAttempt`) with names for sets of value pools (`s`, `o`, `i`, `so`, `si`,
`oi`, `soi`). The modules `AttemptCases` and `AttemptViewCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AttemptFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU8 fromNU5UntilNU6_3 ironwoodPayment rejectSettings allPools onlyPool ironwoodOne orchardOne
    nu8Layout partialContext stylesUntilNU6_3 defaultLimits note zat)

/-! ## Fixed contexts -/

/-- The change modes that a change strategy lists when it is asked for one change output, under the
closure states from NU8, when the account can receive change in every value pool. For the attempt in
the value pool of the payments, the change strategy lists one change output in each value pool of
`ChangeStrategy.sourcePools`: the only source value pool of the attempt. For every other attempt, it
lists one change output in Ironwood, the only open value pool. -/
def nu8Modes : AttemptKind → SourceSummary → List ChangeMode
  | .paymentPool, src =>
    (ChangeStrategy.sourcePools fromNU8 allPools src).map fun x => .shielded x .one
  | .general, _ => [ironwoodOne]

/-- The fixed context with the closure states from NU8, one payment of 40,000 in Ironwood, every
value pool usable and permitted, the account able to receive change in every value pool, the
policy `preferUnlocked`, the note selection `accumulate`, the layout context `nu8Layout`, the
standard ZIP 317 rule with the marginal fee 1,000, the default limits, and the change modes
`nu8Modes`. -/
def nu8Search : SearchContext :=
  { closures := fromNU8
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    transparentSources := .none
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .standard 1_000 .standardFromNU8
    limits := defaultLimits
    listedModes := nu8Modes }

/-- The fixed context `nu8Search` has the guarantees. Lean checks the guarantees of the rule
context of each kind, and the three facts about the change modes, by `decide`. -/
theorem nu8Search_guarantees : nu8Search.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Payouts: one payment of 25,000 in Sapling. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [25_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The change modes that a change strategy lists when it is asked for one change output, under the
closure states from NU5 until NU6.3, when the account can receive change only in Orchard. For
every attempt of the kind `general`, the change strategy lists one change output in Orchard, the
open value pool in which the account can receive change. For the attempt in the value pool `x` of
the payments, it lists one change output in `x` when `x` is Orchard; otherwise the account cannot
receive change in `x`, and the attempt has the change modes of an attempt of the kind `general`.
Both cases give one change output in Orchard. -/
def untilNU6_3Modes : AttemptKind → PoolSet → List ChangeMode := fun _ _ => [orchardOne]

/-- The fixed context with the closure states from NU5 until NU6.3, one payment of 25,000 in
Sapling, Sapling and Orchard usable, every value pool permitted, the account able to receive
change only in Orchard, the policy `preferUnlocked`, the note selection `accumulate`, the styles
of the bundles from NU5 until NU6.3 with the partial size estimate, the standard ZIP 317 rule with
the marginal fee 5,000, the default limits, and the change modes `untilNU6_3Modes`. -/
def untilNU6_3Search : SearchContext :=
  { closures := fromNU5UntilNU6_3
    payouts := saplingPayment
    settings := rejectSettings
    usable := PoolSet.ofBools true true false
    canReceiveChange := onlyPool .orchard
    permitted := allPools
    transparentSources := .none
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := partialContext stylesUntilNU6_3
    feeRule := .standard 5_000 .standardBeforeNU8
    limits := defaultLimits
    listedModes := fun k src => untilNU6_3Modes k src.pools }

/-- The fixed context `untilNU6_3Search` has the guarantees, by `decide`. -/
theorem untilNU6_3Search_guarantees : untilNU6_3Search.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The default limits with the limit 0 on the Ironwood bundle. -/
def noIronwoodLimits : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .ironwood => 0
      | x => defaultLimits.bundleLimit x }

/-! ## Note lists and attempts -/

/-- A note list with `n` notes worth 5,000 at the positions 0 to `n - 1`, and an empty
remainder. -/
def listOf (n : Nat) : NoteList :=
  { notes := (List.range n).map fun i => note 5_000 i
    remainder := { count := 0, totalValue := some (zat 0) } }

/-- The note lists with `count x c` notes for the value pool `x` and the lock class `c`. For the
lock classes `L` of an attempt, the oldest-first list and the most-valuable list have as many notes
as the lock classes of `L` together. -/
def listsOf (count : Pool → LockClass → Nat) : SearchLists :=
  { oldestFirst := fun x L => listOf (L.classes.map (count x)).sum
    mostValuable := fun x L => listOf (L.classes.map (count x)).sum }

/-- Eligible notes in one value pool: two unlocked notes in Ironwood. -/
def oneCounts : Pool → LockClass → Nat
  | .ironwood, .unlocked => 2
  | _, _ => 0

/-- Eligible notes in two value pools: one unlocked note in Sapling and two in Ironwood. -/
def twoCounts : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .ironwood, .unlocked => 2
  | _, _ => 0

/-- Eligible notes in three value pools: one unlocked note in Sapling, one admitted-locked note in
Orchard, and two unlocked notes and one admitted-locked note in Ironwood. -/
def threeCounts : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .orchard, .admittedLocked => 1
  | .ironwood, .unlocked => 2
  | .ironwood, .admittedLocked => 1
  | _, _ => 0

/-- The attempt with the kind `paymentPool`, the only source value pool `x` and the lock classes
`L`. -/
def paymentAttempt (x : Pool) (L : AttemptLocks) : Attempt :=
  { sources := PoolSet.single x, locks := L, kind := .paymentPool }

/-- The attempt with the kind `general`, the source value pools `U` and the lock classes `L`. -/
def generalAttempt (U : PoolSet) (L : AttemptLocks) : Attempt :=
  { sources := U, locks := L, kind := .general }

/-- Sapling alone. -/
def s : PoolSet := PoolSet.ofBools true false false

/-- Orchard alone. -/
def o : PoolSet := PoolSet.ofBools false true false

/-- Ironwood alone. -/
def i : PoolSet := PoolSet.ofBools false false true

/-- Sapling and Orchard. -/
def so : PoolSet := PoolSet.ofBools true true false

/-- Sapling and Ironwood. -/
def si : PoolSet := PoolSet.ofBools true false true

/-- Orchard and Ironwood. -/
def oi : PoolSet := PoolSet.ofBools false true true

/-- Sapling, Orchard and Ironwood. -/
def soi : PoolSet := PoolSet.ofBools true true true

/-- The fixed context `nu8Search` with the policy `p`. -/
def nu8With (p : LockedInputPolicy) : SearchContext := { nu8Search with policy := p }

end InputSelection.Examples.AttemptFixtures
